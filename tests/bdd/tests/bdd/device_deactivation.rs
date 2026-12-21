//! The 90-day rule (features/device_deactivation.feature) end to end: the
//! gateway core and the hourly job share real metadata and queue databases,
//! each on its own connections, and one fake clock.

use std::{
    cell::RefCell,
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use cucumber::{given, then, when};
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::Connection;
use sovra_directory::{
    activity::DAY_SECS, AccountId, Approval, Device, DirectoryError, Enrollment, KeyPackage,
    LogPosition, PackageKind, PersonaId, Requester, Revocation,
};
use sovra_directory_sqlite::{DeviceHooks, KnownDevice, SqliteDirectory};
use sovra_gateway::{connect_message, Account, Gateway, Limits, SessionId};
use sovra_ports::{
    server::{
        DeviceSignature, Frame, Notice, PortError, PushCommand, PushProvider, PushSettings,
        Refusal, SessionToken,
    },
    Clock,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::Queue;
use sovra_queue_sqlite::SqliteQueue;
use sovra_sequencer::{CommitError, MembershipLimits, Sequencer};
use sovra_sequencer_sqlite::SqliteSequencer;
use sovra_server::{gateway::directory::DirectoryDevices, lifecycle, push::Store, registry};

use crate::gateway::doubles::{FakeAccounts, TestOutbox};

type Core = Gateway<SqliteQueue, SqliteSequencer, DirectoryDevices, FakeAccounts, TestOutbox>;

#[derive(Clone)]
struct SharedClock(Arc<AtomicU64>);

impl Clock for SharedClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct WakeLog(Mutex<Vec<DeviceId>>);

impl PushProvider for WakeLog {
    fn wake(&self, device: DeviceId) -> Result<(), PortError> {
        self.0.lock().unwrap().push(device);
        Ok(())
    }
}

struct Link {
    outbox: TestOutbox,
    session: Option<SessionId>,
}

#[derive(cucumber::World)]
#[world(init = Self::new)]
pub struct DeactivationWorld {
    dir: tempfile::TempDir,
    clock: SharedClock,
    limits: Limits,
    core: Option<Core>,
    personas: HashMap<String, PersonaId>,
    /// Each device's persona alias, in approval order.
    devices: Vec<(String, String)>,
    links: HashMap<String, Link>,
    messages: HashMap<MessageId, String>,
    committed: Option<bool>,
    directory_result: Option<Result<(), DirectoryError>>,
    wakes: WakeLog,
}

impl std::fmt::Debug for DeactivationWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeactivationWorld").finish_non_exhaustive()
    }
}

fn number(alias: &str) -> u128 {
    alias
        .bytes()
        .fold(0x5A, |id, byte| (id << 8) | u128::from(byte))
}

fn device_id(alias: &str) -> DeviceId {
    DeviceId(number(alias))
}

fn group_id(alias: &str) -> GroupId {
    GroupId(number(alias))
}

fn key(alias: &str) -> SigningKey {
    SigningKey::from_bytes(&[alias.as_bytes()[0]; 32])
}

fn device(alias: &str) -> Device {
    Device {
        id: device_id(alias),
        signing_key: key(alias).verifying_key().to_bytes(),
    }
}

fn aliases(list: &str) -> Vec<String> {
    list.split('、')
        .map(|item| item.trim_matches('"').to_owned())
        .collect()
}

impl DeactivationWorld {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let metadata = Connection::open(dir.path().join("metadata.db")).unwrap();
        metadata.pragma_update(None, "journal_mode", "WAL").unwrap();
        metadata
            .execute_batch("PRAGMA application_id = 0x53564D44;")
            .unwrap();
        for schema in [
            sovra_sequencer_sqlite::SCHEMA,
            sovra_sequencer_sqlite::REGISTRY_SCHEMA,
            sovra_directory_sqlite::SCHEMA,
            registry::QUEUE_REVOCATIONS_SCHEMA,
            sovra_sequencer_sqlite::DEPARTING_SCHEMA,
            sovra_directory_sqlite::ACTIVITY_SCHEMA,
        ] {
            metadata.execute_batch(schema).unwrap();
        }
        metadata
            .pragma_update(None, "user_version", sovra_server::METADATA_SCHEMA_VERSION)
            .unwrap();
        let queue = Connection::open(dir.path().join("queue.db")).unwrap();
        queue.pragma_update(None, "journal_mode", "WAL").unwrap();
        queue
            .execute_batch(concat!(
                include_str!("../../../../crates/sovra-server/migrations/queue/001_init.sql"),
                include_str!("../../../../crates/sovra-server/migrations/queue/002_entries.sql"),
                include_str!(
                    "../../../../crates/sovra-server/migrations/queue/003_cold_handoff.sql"
                ),
                include_str!(
                    "../../../../crates/sovra-server/migrations/queue/004_cold_binding.sql"
                ),
                include_str!("../../../../crates/sovra-server/migrations/queue/005_push.sql"),
            ))
            .unwrap();
        Self {
            dir,
            clock: SharedClock(Arc::new(AtomicU64::new(1_800_000_000))),
            limits: Limits::default(),
            core: None,
            personas: HashMap::new(),
            devices: vec![],
            links: HashMap::new(),
            messages: HashMap::new(),
            committed: None,
            directory_result: None,
            wakes: WakeLog::default(),
        }
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    fn metadata(&self) -> Connection {
        Connection::open(self.path("metadata.db")).unwrap()
    }

    fn queue_db(&self) -> Connection {
        let connection = Connection::open(self.path("queue.db")).unwrap();
        connection.busy_timeout(Duration::from_millis(1)).unwrap();
        connection
    }

    fn queue(&self) -> SqliteQueue {
        SqliteQueue::from_connection(self.queue_db(), 1_000).unwrap()
    }

    /// The production directory with its hooks. `opaque_directory` skips the
    /// MLS check for scenarios that upload placeholder packages.
    fn directory(&self) -> SqliteDirectory {
        registry::open_directory(self.metadata())
            .unwrap()
            .with_clock(self.clock.clone())
    }

    fn opaque_directory(&self) -> SqliteDirectory {
        self.directory().with_hooks(DeviceHooks {
            validate_leaf: |_, _| Ok(()),
            enrolled: |_, _| Ok(()),
            revoked: |_, _| Ok(()),
            deactivated: |_, _| Ok(()),
        })
    }

    fn sequencer(&self) -> SqliteSequencer {
        SqliteSequencer::new(self.metadata(), MembershipLimits::default()).unwrap()
    }

    fn core(&mut self) -> &mut Core {
        if self.core.is_none() {
            let mut accounts = FakeAccounts::default();
            for persona in self.personas.keys() {
                let account = number(persona);
                accounts.sign_in(SessionToken(account.to_be_bytes()), Account(account));
            }
            self.core = Some(Gateway::new(
                self.queue(),
                self.sequencer(),
                DirectoryDevices::new(self.directory(), self.metadata()),
                accounts,
                self.limits,
            ));
        }
        self.core.as_mut().unwrap()
    }

    fn persona_of(&self, alias: &str) -> String {
        self.devices
            .iter()
            .find(|(device, _)| device == alias)
            .map(|(_, persona)| persona.clone())
            .expect("known device")
    }

    /// The account and persona that own a device.
    fn owner(&self, alias: &str) -> (AccountId, PersonaId) {
        let persona = self.persona_of(alias);
        (AccountId(number(&persona)), self.personas[&persona])
    }

    fn position(&self, alias: &str) -> LogPosition {
        let (account, persona) = self.owner(alias);
        self.directory()
            .next_log_position(account, persona)
            .unwrap()
    }

    fn enroll(&mut self, approver: &str, alias: &str) -> Result<(), DirectoryError> {
        let (account, persona) = self.owner(approver);
        let position = self.position(approver);
        let new = device(alias);
        let approval = new.approval_message_v2(persona, position, device_id(approver));
        self.directory().enroll_device(
            account,
            persona,
            Enrollment {
                device: new,
                approval: Some(Approval {
                    approver_device_id: device_id(approver),
                    approval_sig: key(approver).sign(&approval).to_bytes(),
                }),
                possession_sig: key(alias)
                    .sign(&new.possession_message(persona, position.seq))
                    .to_bytes(),
                log_seq: position.seq,
            },
        )?;
        self.devices
            .push((alias.to_owned(), self.persona_of(approver)));
        Ok(())
    }

    fn revoke(&mut self, revoker: &str, alias: &str) -> Result<(), DirectoryError> {
        let (account, persona) = self.owner(revoker);
        let position = self.position(revoker);
        let mut record = Revocation {
            device: device_id(alias),
            revoker: device_id(revoker),
            signature: [0; 64],
            log_seq: position.seq,
        };
        record.signature = key(revoker)
            .sign(&record.signing_message_v2(persona, position.previous_hash))
            .to_bytes();
        self.directory().revoke_device(account, persona, record)
    }

    fn upload(&mut self, alias: &str, id: u128) -> Result<(), DirectoryError> {
        let (account, persona) = self.owner(alias);
        let mut package = KeyPackage {
            id,
            kind: PackageKind::OneTime,
            bytes: vec![1, 2, 3],
            signature: [0; 64],
        };
        package.signature = key(alias)
            .sign(&package.signing_message(persona, device_id(alias)))
            .to_bytes();
        self.opaque_directory()
            .upload_key_package(account, persona, device_id(alias), package)
    }

    fn connect_as(&mut self, alias: &str, account: &str, signer: &str) -> Option<SessionId> {
        let now = self.clock.now_unix();
        let core = self.core();
        let challenge = core.challenge(now).unwrap();
        let Frame::Challenge(nonce) = challenge.frame() else {
            unreachable!()
        };
        let id = device_id(alias);
        let answer = Frame::Authenticate {
            session: SessionToken(number(account).to_be_bytes()),
            device: id,
            signature: DeviceSignature(key(signer).sign(&connect_message(&nonce, id)).to_bytes()),
        };
        let outbox = TestOutbox::new(1_000);
        let session = match core.authenticate(challenge, answer, outbox.clone(), now) {
            Ok(session) => Some(session),
            Err(refusal) => {
                outbox.record(Frame::Refused(refusal));
                outbox.close();
                None
            }
        };
        let link = Link { outbox, session };
        self.links.insert(alias.to_owned(), link);
        session
    }

    fn connect(&mut self, alias: &str) -> Option<SessionId> {
        self.connect_as(alias, &self.persona_of(alias), alias)
    }

    fn disconnect(&mut self, alias: &str) {
        if let Some(session) = self
            .links
            .get_mut(alias)
            .and_then(|link| link.session.take())
        {
            self.core().detach(session);
        }
    }

    fn handle(&mut self, alias: &str, frame: Frame) {
        let session = self.links[alias].session.expect("connected");
        self.core().handle(session, frame);
    }

    fn frames(&self, alias: &str) -> Vec<Frame> {
        self.links[alias].outbox.frames()
    }

    fn notices(&self, alias: &str) -> Vec<Notice> {
        self.frames(alias)
            .into_iter()
            .filter_map(|frame| match frame {
                Frame::Notice(notice) => Some(notice),
                _ => None,
            })
            .collect()
    }

    fn commit(&mut self, sender: &str, alias: &str, add: &[&str], remove: &[&str]) {
        let epoch = self.sequencer().epoch(group_id("G")).unwrap();
        let envelope = self.envelope(sender, alias, EnvelopeKind::Handshake, epoch);
        let id = envelope.id;
        let ids = |list: &[&str]| list.iter().map(|alias| device_id(alias)).collect();
        self.handle(
            sender,
            Frame::Commit {
                envelope,
                add: ids(add),
                remove: ids(remove),
            },
        );
        self.committed = Some(
            self.frames(sender)
                .iter()
                .any(|frame| matches!(frame, Frame::Accepted { id: got, .. } if *got == id)),
        );
    }

    fn envelope(
        &mut self,
        sender: &str,
        alias: &str,
        kind: EnvelopeKind,
        epoch: Epoch,
    ) -> Envelope {
        let id = MessageId(number(alias));
        self.messages.insert(id, alias.to_owned());
        Envelope {
            id,
            group: group_id("G"),
            sender: device_id(sender),
            kind,
            epoch,
            ciphertext: vec![0xAB; 3],
        }
    }

    /// One hourly run, in the order the server uses.
    fn job(&mut self) {
        assert!(self.core().refresh());
        let (mut directory, mut queue) = (self.directory(), self.queue());
        let review = lifecycle::review_devices(&mut directory, &queue).unwrap();
        assert_eq!(review.failed, 0);
        // A failed cleanup is retried by the next run.
        let _ = registry::apply_queue_revocations(&self.metadata(), &mut queue);
        let _ = lifecycle::release_cleared_backlogs(&mut directory, &mut queue);
        assert!(self.core().refresh());
    }

    /// One pass of the push worker, asking the gateway who may be woken.
    fn push(&mut self) {
        let store = Store::new(self.queue_db());
        self.core();
        let core = RefCell::new(self.core.as_mut().unwrap());
        store
            .tick(&self.clock, &self.wakes, |device| {
                core.borrow_mut().push_online(device).ok()
            })
            .unwrap();
    }

    /// Push subscriptions and reminders stored for a device.
    fn push_rows(&self, alias: &str) -> (usize, usize) {
        self.queue_db()
            .query_row(
                "SELECT (SELECT count(*) FROM push_subscription WHERE device = ?1),
                        (SELECT count(*) FROM push_reminder WHERE device = ?1)",
                [device_id(alias).0.to_be_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }

    fn advance(&self, days: u64) {
        self.clock.0.fetch_add(days * DAY_SECS, Ordering::SeqCst);
    }

    fn pending(&self, alias: &str) -> usize {
        let pending = self
            .queue()
            .pending(group_id("G"), device_id(alias), 1_000)
            .unwrap();
        pending.len()
    }

    fn is_active(&self, alias: &str) -> bool {
        matches!(
            self.directory().find_device(device_id(alias)).unwrap(),
            Some(KnownDevice::Active(..))
        )
    }

    fn removals(&self, alias: &str, group: &str, removed: &str) -> usize {
        let expected = Notice::RemovalNeeded {
            group: group_id(group),
            device: device_id(removed),
        };
        self.notices(alias)
            .into_iter()
            .filter(|notice| *notice == expected)
            .count()
    }
}

#[given(regex = r#"^角色 "(\S+)" 有裝置 (.+)$"#)]
fn define_persona(world: &mut DeactivationWorld, persona: String, devices: String) {
    let devices = aliases(&devices);
    let mut directory = world.directory();
    let account = AccountId(number(&persona));
    let bootstrap = directory.prepare_persona(account).unwrap();
    let id = bootstrap.persona();
    let root = device(&devices[0]);
    let proof = key(&devices[0]).sign(&root.possession_message(id, 1));
    directory
        .register_first_device(account, bootstrap, root, proof.to_bytes())
        .unwrap();
    world.personas.insert(persona.clone(), id);
    world.devices.push((devices[0].clone(), persona));
    for alias in &devices[1..] {
        world.enroll(&devices[0], alias).unwrap();
    }
}

#[given(regex = r#"^群組 "(\w+)" 的成員是 (.+)$"#)]
fn define_group(world: &mut DeactivationWorld, group: String, members: String) {
    let members: Vec<_> = aliases(&members).iter().map(|m| device_id(m)).collect();
    world
        .sequencer()
        .create_group(group_id(&group), members[0], &members)
        .unwrap();
    let mut queue = world.queue();
    for member in members {
        queue.add_member(group_id(&group), member).unwrap();
    }
}

#[given(regex = r"^每條連線的未確認通知上限是 (\d+) 則$")]
fn notice_limit(world: &mut DeactivationWorld, limit: usize) {
    world.limits.max_notices = limit;
    restart(world);
    for alias in ["A", "B"] {
        assert!(world.connect(alias).is_some());
    }
}

#[given(regex = r#"^"(\w+)" 連線$"#)]
#[when(regex = r#"^"(\w+)" 連線$"#)]
fn connect(world: &mut DeactivationWorld, alias: String) {
    assert!(world.connect(&alias).is_some(), "{alias} was refused");
    assert_eq!(world.frames(&alias)[0], Frame::Ready);
    world.handle(
        &alias,
        Frame::Resume {
            group: group_id("G"),
        },
    );
}

#[given(regex = r#"^"(\w+)" 剛離線$"#)]
fn just_left(world: &mut DeactivationWorld, alias: String) {
    connect(world, alias.clone());
    world.disconnect(&alias);
}

#[given(regex = r#"^"(\w+)" 離線$"#)]
#[when(regex = r#"^"(\w+)" 離線$"#)]
fn disconnect(world: &mut DeactivationWorld, alias: String) {
    world.disconnect(&alias);
}

#[when(regex = r#"^"(\w+)" 重新連線$"#)]
fn reconnect(world: &mut DeactivationWorld, alias: String) {
    world.disconnect(&alias);
    connect(world, alias);
}

#[when(regex = r#"^"(\w+)" 嘗試連線$"#)]
fn try_connect(world: &mut DeactivationWorld, alias: String) {
    world.connect(&alias);
}

#[when(regex = r#"^有人以錯誤的金鑰冒充 "(\w+)" 連線$"#)]
fn impersonate(world: &mut DeactivationWorld, alias: String) {
    let account = world.persona_of(&alias);
    world.connect_as(&alias, &account, "X");
}

#[when(regex = r#"^"(\w+)" 的帳號以 "(\w+)" 的簽章連線$"#)]
fn other_account(world: &mut DeactivationWorld, account: String, alias: String) {
    let account = world.persona_of(&account);
    world.connect_as(&alias, &account, &alias);
}

#[given(regex = r#"^"(\w+)" 送出訊息 "(\w+)"$"#)]
#[when(regex = r#"^"(\w+)" 送出訊息 "(\w+)"$"#)]
fn send(world: &mut DeactivationWorld, sender: String, alias: String) {
    let envelope = world.envelope(&sender, &alias, EnvelopeKind::Application, Epoch(0));
    let id = envelope.id;
    world.handle(&sender, Frame::Send(envelope));
    assert!(world
        .frames(&sender)
        .iter()
        .any(|frame| matches!(frame, Frame::Accepted { id: got, .. } if *got == id)));
}

#[given(regex = r#"^"(\w+)" 送出 commit "(\w+)"$"#)]
#[when(regex = r#"^"(\w+)" 送出 commit "(\w+)"$"#)]
fn send_commit(world: &mut DeactivationWorld, sender: String, alias: String) {
    world.commit(&sender, &alias, &[], &[]);
    assert_eq!(world.committed, Some(true));
}

#[when(regex = r#"^"(\w+)" 提交(移除|加入) "(\w+)" 的 commit$"#)]
fn change_member(world: &mut DeactivationWorld, sender: String, change: String, alias: String) {
    let (id, member) = (format!("{change}{alias}"), [alias.as_str()]);
    if change == "移除" {
        world.commit(&sender, &id, &[], &member);
    } else {
        world.commit(&sender, &id, &member, &[]);
    }
    assert_eq!(world.committed, Some(true));
}

#[then("commit 被接受")]
fn commit_accepted(world: &mut DeactivationWorld) {
    assert_eq!(world.committed, Some(true));
}

#[given(regex = r#"^"(\w+)" 確認收到所有訊息$"#)]
fn ack_all(world: &mut DeactivationWorld, alias: String) {
    let deliveries = world.frames(&alias).into_iter();
    let last = deliveries
        .filter_map(|frame| match frame {
            Frame::Deliver { seq, .. } => Some(seq),
            _ => None,
        })
        .next_back()
        .expect("a delivery");
    world.handle(
        &alias,
        Frame::Ack {
            group: group_id("G"),
            upto: last,
        },
    );
}

#[when(regex = r#"^"(\w+)" 確認收到所有通知$"#)]
fn ack_notices(world: &mut DeactivationWorld, alias: String) {
    for notice in world.notices(&alias) {
        world.handle(&alias, Frame::AckNotice(notice));
    }
}

#[given(regex = r"^背景工作照常執行 (\d+) 天$")]
#[when(regex = r"^背景工作照常執行 (\d+) 天$")]
fn days_pass(world: &mut DeactivationWorld, days: u64) {
    for _ in 0..days {
        world.advance(1);
        world.job();
    }
}

#[given(regex = r"^背景工作停擺 (\d+) 天$")]
fn job_stalls(world: &mut DeactivationWorld, days: u64) {
    world.advance(days);
}

/// Every connection is lost and nothing runs while the clock goes on.
#[given(regex = r"^伺服器停機 (\d+) 天後恢復$")]
fn outage(world: &mut DeactivationWorld, days: u64) {
    restart(world);
    world.advance(days);
}

#[when("背景工作執行一次")]
fn run_job(world: &mut DeactivationWorld) {
    world.job();
}

#[when(regex = r"^背景工作重複執行 (\d+) 次$")]
fn repeat_job(world: &mut DeactivationWorld, times: usize) {
    for _ in 0..times {
        world.job();
    }
}

#[given("佇列無法寫入時背景工作照常執行 1 天")]
#[when("佇列無法寫入時背景工作照常執行 1 天")]
fn job_with_locked_queue(world: &mut DeactivationWorld) {
    world.advance(1);
    let writer = world.queue_db();
    // Opening a queue writes its dedup clock, so the job's own connections
    // open first and only the cleanup meets the lock.
    assert!(world.core().refresh());
    let (mut directory, mut queue) = (world.directory(), world.queue());
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let review = lifecycle::review_devices(&mut directory, &queue).unwrap();
    assert_eq!(review.failed, 0);
    let revoked = registry::apply_queue_revocations(&world.metadata(), &mut queue);
    let released = lifecycle::release_cleared_backlogs(&mut directory, &mut queue);
    assert!(revoked.is_err() || released.is_err(), "nothing to clean up");
    writer.execute_batch("ROLLBACK").unwrap();
}

#[when("伺服器重新啟動")]
fn restart(world: &mut DeactivationWorld) {
    world.core = None;
    world.links.clear();
}

#[given("升級前沒有任何裝置的最後上線紀錄")]
fn no_activity_records(world: &mut DeactivationWorld) {
    let metadata = world.metadata();
    metadata.execute("DELETE FROM device_activity", []).unwrap();
}

#[given(regex = r#"^"(\w+)" 先上傳一份 KeyPackage$"#)]
fn uploaded(world: &mut DeactivationWorld, alias: String) {
    world.upload(&alias, 1).unwrap();
}

#[when(regex = r#"^停用的 "(\w+)" (.+)$"#)]
fn deactivated_acts(world: &mut DeactivationWorld, alias: String, action: String) {
    let result = match action.as_str() {
        r#"核准新裝置 "D""# => world.enroll(&alias, "D"),
        r#"撤銷 "A""# => world.revoke(&alias, "A"),
        "上傳新的 KeyPackage" => world.upload(&alias, 2),
        "被取用 KeyPackage" => {
            let (account, persona) = world.owner(&alias);
            let requester = Requester { account, persona };
            world
                .opaque_directory()
                .take_key_package(requester, persona, device_id(&alias))
                .map(|_| ())
        }
        other => panic!("unknown action {other}"),
    };
    world.directory_result = Some(result);
}

#[then("目錄拒絕這個動作")]
fn directory_refuses(world: &mut DeactivationWorld) {
    assert_eq!(world.directory_result, Some(Err(DirectoryError)));
    assert!(world.is_active("A"));
}

#[when(regex = r#"^"(\w+)" 撤銷 "(\w+)"$"#)]
fn revoke(world: &mut DeactivationWorld, revoker: String, alias: String) {
    world.revoke(&revoker, &alias).unwrap();
}

#[when(regex = r#"^"(\w+)" 核准新裝置 "(\w+)"$"#)]
fn approve(world: &mut DeactivationWorld, approver: String, alias: String) {
    world.enroll(&approver, &alias).unwrap();
}

#[then(regex = r#"^"(\w+)" 仍有效$"#)]
fn still_active(world: &mut DeactivationWorld, alias: String) {
    assert!(world.is_active(&alias));
}

#[then(regex = r#"^"(\w+)" 仍有效，並保留 (\d+) 則待收訊息$"#)]
fn active_with_backlog(world: &mut DeactivationWorld, alias: String, count: usize) {
    assert!(world.is_active(&alias));
    assert_eq!(world.pending(&alias), count);
}

#[then(regex = r#"^"(\w+)" 已停用$"#)]
fn deactivated(world: &mut DeactivationWorld, alias: String) {
    assert!(matches!(
        world.directory().find_device(device_id(&alias)).unwrap(),
        Some(KnownDevice::Deactivated(..))
    ));
}

#[then(regex = r#"^"(\w+)" 不在群組 "(\w+)" 的名單$"#)]
fn off_roster(world: &mut DeactivationWorld, alias: String, group: String) {
    assert_eq!(
        world
            .sequencer()
            .recipients(group_id(&group), device_id(&alias)),
        Err(CommitError::NotAMember)
    );
    let recipients = world
        .sequencer()
        .recipients(group_id(&group), device_id("A"))
        .unwrap();
    assert_eq!(recipients, [device_id("B")]);
}

#[then(regex = r#"^"(\w+)" 仍在群組 "(\w+)" 的名單$"#)]
fn on_roster(world: &mut DeactivationWorld, alias: String, group: String) {
    assert!(world
        .sequencer()
        .recipients(group_id(&group), device_id(&alias))
        .is_ok());
}

#[then(regex = r#"^"(\w+)" 的佇列成員資格與待收密文已清除$"#)]
fn queue_released(world: &mut DeactivationWorld, alias: String) {
    let memberships: usize = world
        .queue_db()
        .query_row(
            "SELECT count(*) FROM queue_members WHERE device_id = ?1",
            [device_id(&alias).0.to_be_bytes()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(memberships, 0);
    queue_empty(world);
}

#[then("佇列沒有任何密文")]
fn queue_empty(world: &mut DeactivationWorld) {
    let entries: usize = world
        .queue_db()
        .query_row(
            "SELECT (SELECT count(*) FROM queue_application) + (SELECT count(*) FROM queue_handshake)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(entries, 0);
}

#[then(regex = r#"^"(\w+)" 收到 (\d+) 次從群組 "(\w+)" 移除 "(\w+)" 的通知$"#)]
fn removal_notices(
    world: &mut DeactivationWorld,
    alias: String,
    count: usize,
    group: String,
    removed: String,
) {
    assert_eq!(world.removals(&alias, &group, &removed), count);
}

fn reminders(world: &DeactivationWorld, alias: &str, absent: &str) -> Vec<(u32, u64)> {
    world
        .notices(alias)
        .into_iter()
        .filter_map(|notice| match notice {
            Notice::InactiveDevice {
                device,
                day,
                deactivate_at,
            } if device == device_id(absent) => Some((day, deactivate_at)),
            _ => None,
        })
        .collect()
}

#[then(
    regex = r#"^"(\w+)" 共收到 (\d+) 次 "(\w+)" 的提醒，最後一次是第 (\d+) 天的提醒，還有 (\d+) 天停用$"#
)]
fn reminded(
    world: &mut DeactivationWorld,
    alias: String,
    count: usize,
    absent: String,
    day: u32,
    left: u64,
) {
    let reminders = reminders(world, &alias, &absent);
    assert_eq!(reminders.len(), count);
    let deactivate_at = world.clock.now_unix() + left * DAY_SECS;
    assert_eq!(reminders.last(), Some(&(day, deactivate_at)));
}

#[then(regex = r#"^"(\w+)" 共收到 0 次 "(\w+)" 的提醒$"#)]
fn not_reminded(world: &mut DeactivationWorld, alias: String, absent: String) {
    assert!(reminders(world, &alias, &absent).is_empty());
}

#[then(regex = r#"^"(\w+)" 的連線仍開啟$"#)]
fn still_open(world: &mut DeactivationWorld, alias: String) {
    assert!(!world.links[&alias].outbox.is_closed());
}

#[then(regex = r#"^"(\w+)" 的連線以「(\S+)」關閉$"#)]
fn refused(world: &mut DeactivationWorld, alias: String, reason: String) {
    let refusal = match reason.as_str() {
        "已停用" => Refusal::Deactivated,
        "未授權" => Refusal::Unauthorized,
        other => panic!("unknown refusal {other}"),
    };
    assert_eq!(world.frames(&alias), [Frame::Refused(refusal)]);
}

fn cleared_notices(world: &DeactivationWorld, alias: &str) -> Vec<Notice> {
    let mut notices = world.notices(alias);
    notices.retain(|notice| matches!(notice, Notice::BacklogCleared { .. }));
    notices
}

#[then(regex = r#"^"(\w+)" 得知群組 "(\w+)" 到序號 (\d+) 的訊息已清除，(須|不須)重新加入$"#)]
fn told_cleared(
    world: &mut DeactivationWorld,
    alias: String,
    group: String,
    upto: u64,
    rejoin: String,
) {
    let cleared = Notice::BacklogCleared {
        group: group_id(&group),
        upto: Seq(upto),
        rejoin: rejoin == "須",
    };
    assert_eq!(cleared_notices(world, &alias), [cleared]);
    // Told before anything is delivered.
    assert_eq!(world.frames(&alias)[1], Frame::Notice(cleared));
}

#[then(regex = r#"^"(\w+)" 沒有收到清除通知$"#)]
fn nothing_cleared(world: &mut DeactivationWorld, alias: String) {
    assert_eq!(cleared_notices(world, &alias), []);
}

#[then(regex = r#"^"(\w+)" 收到的訊息依序是 (.+)$"#)]
fn delivered(world: &mut DeactivationWorld, alias: String, expected: String) {
    let delivered: Vec<_> = world
        .frames(&alias)
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::Deliver { envelope, .. } => Some(world.messages[&envelope.id].clone()),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, aliases(&expected));
}

#[then(regex = r#"^角色 "(\S+)" 只剩一台有效裝置$"#)]
fn one_left(world: &mut DeactivationWorld, persona: String) {
    let active = world
        .devices
        .iter()
        .filter(|(device, owner)| *owner == persona && world.is_active(device))
        .count();
    assert_eq!(active, 1);
}

#[given(regex = r#"^"(\w+)" 已訂閱推播，並排定 (\d+) 天後的加密提醒$"#)]
fn subscribed(world: &mut DeactivationWorld, alias: String, days: u64) {
    let store = Store::new(world.queue_db());
    let endpoint = format!("https://fcm.googleapis.com/send/{alias}");
    let schedule = PushCommand::Schedule {
        at: world.clock.now_unix() + days * DAY_SECS,
        ciphertext: vec![0; 32],
    };
    for command in [PushCommand::Subscribe(endpoint), schedule] {
        store.apply(device_id(&alias), command).unwrap();
    }
}

/// Passes are 10 seconds apart, so coalescing hides no repeated wake.
#[when(regex = r"^推播工作每 10 秒執行一次，共 (\d+) 次$")]
fn push_passes(world: &mut DeactivationWorld, passes: usize) {
    for _ in 0..passes {
        world.clock.0.fetch_add(10, Ordering::SeqCst);
        world.push();
    }
}

#[then(regex = r#"^"(\w+)" 共被推播叫醒 (\d+) 次$"#)]
fn woken(world: &mut DeactivationWorld, alias: String, count: usize) {
    let wakes = world.wakes.0.lock().unwrap();
    let woken = wakes.iter().filter(|woken| **woken == device_id(&alias));
    assert_eq!(woken.count(), count);
}

#[then(regex = r#"^"(\w+)" 的推播訂閱與加密提醒(仍保留|已清除)$"#)]
fn push_data(world: &mut DeactivationWorld, alias: String, state: String) {
    let rows = if state == "仍保留" { (1, 1) } else { (0, 0) };
    assert_eq!(world.push_rows(&alias), rows);
}
