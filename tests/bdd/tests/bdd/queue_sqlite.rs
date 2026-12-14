use std::{
    collections::HashMap,
    fmt, fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};

use cucumber::{given, then, when};
use rusqlite::Connection;
use sovra_ports::server::{ColdKey, ColdStorage, PortError};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Queue, QueueError};
use sovra_queue_sqlite::SqliteQueue;
use sovra_server::registry::apply_queue_revocations;

use crate::device_directory::{approve_other, revoke_other, server_metadata};

const A: DeviceId = DeviceId(1);
const B: DeviceId = DeviceId(2);
const C: DeviceId = DeviceId(3);
const GROUP: GroupId = GroupId(1);

#[derive(cucumber::World, Default)]
pub struct QueueWorld {
    queue: Option<SqliteQueue>,
    inspect: Option<Connection>,
    result: Option<Result<AppendOutcome, AppendError>>,
    delivered: Vec<(Seq, Envelope)>,
    cold: TestColdStorage,
    external: Option<ExternalQueueDirectory>,
    revocations: Option<tempfile::TempDir>,
}

impl fmt::Debug for QueueWorld {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueWorld").finish_non_exhaustive()
    }
}

impl QueueWorld {
    fn queue(&mut self) -> &mut SqliteQueue {
        self.queue.as_mut().expect("scenario must set up its queue")
    }

    fn append(&mut self, id: u128, kind: EnvelopeKind) {
        self.result = Some(self.queue().append(Envelope {
            id: MessageId(id),
            group: GROUP,
            sender: A,
            kind,
            epoch: Epoch(0),
            ciphertext: id.to_be_bytes().to_vec(),
        }));
    }

    fn pending_at_c(&mut self) -> Vec<Seq> {
        self.queue()
            .pending(GROUP, C, 100)
            .expect("read C's queue")
            .into_iter()
            .map(|(seq, _)| seq)
            .collect()
    }
}

#[given("SQLite 佇列已有 A、B、C 三台裝置")]
fn seed(world: &mut QueueWorld) {
    seed_with_quota(world, 1);
}

#[given(regex = r#"^群組 "G" 的成員裝置有 "A"、"B"、"C"$"#)]
fn seed_offline(world: &mut QueueWorld) {
    seed_with_quota(world, 1_000);
}

fn seed_with_quota(world: &mut QueueWorld, quota: u32) {
    static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
    let uri = format!("file:sovra-queue-bdd-{id}?mode=memory&cache=shared");
    let connection = Connection::open(&uri).unwrap();
    migrate_queue(&connection);
    world.inspect = Some(Connection::open(uri).unwrap());
    let queue = SqliteQueue::with_cold_storage(connection, quota, world.cold.clone()).unwrap();
    add_devices(world, queue);
}

fn migrate_queue(connection: &Connection) {
    connection
        .execute_batch(concat!(
            include_str!("../../../../crates/sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/002_entries.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/003_cold_handoff.sql"),
        ))
        .unwrap();
}

fn add_devices(world: &mut QueueWorld, mut queue: SqliteQueue) {
    for device in [A, B, C] {
        queue.add_member(GROUP, device).unwrap();
    }
    world.queue = Some(queue);
}

struct ExternalQueueDirectory(PathBuf);

impl ExternalQueueDirectory {
    fn connect(&self) -> Connection {
        let connection = Connection::open(self.0.join("queue.db")).unwrap();
        connection.busy_timeout(Duration::from_millis(250)).unwrap();
        connection
    }
}

impl Drop for ExternalQueueDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[given("群組使用外部冷儲存且熱佇列上限為 1 則")]
fn seed_external(world: &mut QueueWorld) {
    static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
    let directory = ExternalQueueDirectory(
        std::env::temp_dir().join(format!("sovra-queue-external-{}-{id}", std::process::id())),
    );
    fs::create_dir(&directory.0).unwrap();
    let connection = directory.connect();
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    migrate_queue(&connection);
    world.inspect = Some(directory.connect());
    world.external = Some(directory);
    let queue = open_external(world);
    add_devices(world, queue);
}

fn open_external(world: &QueueWorld) -> SqliteQueue {
    SqliteQueue::with_external_cold_storage(
        world.external.as_ref().unwrap().connect(),
        1,
        world.cold.clone(),
    )
    .unwrap()
}

#[when(regex = r"^A (?:送出|重送)一般訊息 (\d+)$")]
fn append_app(world: &mut QueueWorld, id: u128) {
    world.append(id, EnvelopeKind::Application);
}

#[when(regex = r"^A 送出交握訊息 (\d+)$")]
fn append_handshake(world: &mut QueueWorld, id: u128) {
    world.append(id, EnvelopeKind::Handshake);
}

#[when(regex = r"^([BC]) 確認收到序號 (\d+)$")]
fn ack(world: &mut QueueWorld, name: char, seq: u64) {
    let device = if name == 'B' { B } else { C };
    world.queue().ack(GROUP, device, Seq(seq)).unwrap();
}

#[then(regex = r"^C 仍待收序號 (\d+)$")]
fn backlog(world: &mut QueueWorld, seq: u64) {
    assert_eq!(world.pending_at_c(), [Seq(seq)]);
}

#[then(regex = r"^C 依序待收序號 (\d+) 和 (\d+)$")]
fn ordered(world: &mut QueueWorld, first: u64, second: u64) {
    assert_eq!(world.result, Some(Ok(outcome(second, &[]))));
    assert_eq!(world.pending_at_c(), [Seq(first), Seq(second)]);
}

#[then("佇列已清除收到確認的密文")]
fn cleared(world: &mut QueueWorld) {
    let rows = world
        .inspect
        .as_ref()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM queue_application", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[then(regex = r"^回應重複訊息的原序號 (\d+)$")]
fn duplicate(world: &mut QueueWorld, seq: u64) {
    assert_eq!(
        world.result,
        Some(Err(AppendError::Duplicate {
            outcome: outcome(seq, &[])
        }))
    );
}

#[then("回應收件裝置容量已滿")]
fn quota(world: &mut QueueWorld) {
    assert_eq!(world.result, Some(Ok(outcome(3, &[B, C]))));
}

#[given(regex = r#"^"A" 在群組 "G" 送出訊息 "m1"$"#)]
fn first_message(world: &mut QueueWorld) {
    world.append(1, EnvelopeKind::Application);
    assert_eq!(world.result, Some(Ok(outcome(1, &[]))));
}

#[when(regex = r#"^"([BC])" 確認收到 "m1"$"#)]
fn acknowledge_first(world: &mut QueueWorld, recipient: char) {
    ack(world, recipient, 1);
}

#[then(regex = r#"^"m1" 仍保留在佇列$"#)]
fn first_is_still_queued(world: &mut QueueWorld) {
    backlog(world, 1);
}

#[then(regex = r#"^"m1" 可以被刪除$"#)]
fn first_can_be_deleted(world: &mut QueueWorld) {
    cleared(world);
}

#[given("一則密文仍有兩台裝置待收")]
fn queue_with_two_pending_devices(world: &mut QueueWorld) {
    seed_external(world);
    first_message(world);
    for device in [B, C] {
        assert_eq!(world.queue().pending(GROUP, device, 10).unwrap().len(), 1);
    }
}

fn revoke_recipient(world: &mut QueueWorld) {
    let (metadata, mut directory, persona) = server_metadata();
    approve_other(&mut directory, persona).unwrap();
    revoke_other(&mut directory, persona).unwrap();
    world.revocations = Some(metadata);
}

fn revocations(world: &QueueWorld) -> Connection {
    let metadata = world
        .revocations
        .as_ref()
        .unwrap()
        .path()
        .join("metadata.db");
    Connection::open(metadata).unwrap()
}

#[when("撤銷其中一台裝置並清理佇列")]
fn revoke_and_clean(world: &mut QueueWorld) {
    revoke_recipient(world);
    let metadata = revocations(world);
    apply_queue_revocations(&metadata, world.queue()).unwrap();
    apply_queue_revocations(&metadata, world.queue()).unwrap();
}

#[when("裝置撤銷成功但佇列暫時無法寫入")]
fn temporary_queue_write_failure(world: &mut QueueWorld) {
    revoke_recipient(world);
    let metadata = revocations(world);
    let writer = world.external.as_ref().unwrap().connect();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        apply_queue_revocations(&metadata, world.queue()),
        Err(QueueError::Unavailable)
    );
    writer.execute_batch("ROLLBACK").unwrap();
}

#[when("重新開啟兩個資料庫並重試清理")]
fn reopen_and_clean(world: &mut QueueWorld) {
    drop(world.queue.take());
    world.queue = Some(open_external(world));
    let metadata = revocations(world);
    apply_queue_revocations(&metadata, world.queue()).unwrap();
}

#[then("另一台裝置仍可接收該密文")]
fn intact_after_revocation(world: &mut QueueWorld) {
    assert_eq!(
        world.queue().pending(GROUP, B, 10),
        Err(QueueError::NotAMember)
    );
    let pending = world.queue().pending(GROUP, C, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, Seq(1));
    assert_eq!(pending[0].1.ciphertext, 1_u128.to_be_bytes());
    assert_eq!(
        world.queue().add_member(GROUP, B),
        Err(QueueError::DeviceDeactivated)
    );
}

#[then("剩餘裝置確認後密文可從佇列移除")]
fn remove_revocation_scenario_message(world: &mut QueueWorld) {
    ack(world, 'C', 1);
    cleared(world);
}

#[given(regex = r#"^"C" 已離線 30 天$"#)]
fn offline_device_does_not_acknowledge(world: &mut QueueWorld) {
    assert!(world.pending_at_c().is_empty());
}

#[given(regex = r#"^期間 "A" 送出 500 則訊息與 3 個 commit$"#)]
fn append_backlog(world: &mut QueueWorld) {
    for seq in 1..=503 {
        let kind = if [1, 252, 503].contains(&seq) {
            EnvelopeKind::Handshake
        } else {
            EnvelopeKind::Application
        };
        world.append(u128::from(seq), kind);
        assert_eq!(world.result, Some(Ok(outcome(seq, &[]))));
    }
}

#[when(regex = r#"^"C" 重新連線$"#)]
fn reconnect(world: &mut QueueWorld) {
    world.delivered = world.queue().pending(GROUP, C, 1_000).unwrap();
}

#[then(regex = r#"^"C" 依序收到 3 個 commit 與 500 則訊息，沒有遺漏或重複$"#)]
fn assert_delivered(world: &mut QueueWorld) {
    assert_eq!(world.delivered.len(), 503);
    for (index, (seq, envelope)) in world.delivered.iter().enumerate() {
        let expected = index as u64 + 1;
        assert_eq!(*seq, Seq(expected));
        assert_eq!(envelope.id, MessageId(u128::from(expected)));
        assert_eq!(
            envelope.kind == EnvelopeKind::Handshake,
            [1, 252, 503].contains(&expected)
        );
    }
}

#[given("每台收件裝置在此群組的一般訊息上限是 1 則")]
fn one_message_quota(world: &mut QueueWorld) {
    seed_with_quota(world, 1);
}

#[given(regex = r#"^"C" 已有 1 則待收訊息，"B" 已確認收到$"#)]
fn c_full_b_free(world: &mut QueueWorld) {
    first_message(world);
    ack(world, 'B', 1);
}

#[when(regex = r#"^"A" 再送出一則一般訊息$"#)]
fn append_over_quota(world: &mut QueueWorld) {
    world.append(2, EnvelopeKind::Application);
}

#[then(regex = r#"^只有 "C" 收到需要移到冷儲存的結果$"#)]
fn cold_only_for_full_recipient(world: &mut QueueWorld) {
    assert_eq!(world.result, Some(Ok(outcome(2, &[C]))));
}

#[then(regex = r#"^"B" 照常待收新訊息，"C" 的新訊息仍可補收$"#)]
fn payload_survives_handoff(world: &mut QueueWorld) {
    assert_eq!(world.pending_at_c(), [Seq(1), Seq(2)]);
    let pending = world.queue().pending(GROUP, B, 1).unwrap();
    assert_eq!(pending[0].0, Seq(2));
}

#[then("commit 不受容量上限影響")]
fn handshake_bypasses_quota(world: &mut QueueWorld) {
    world.append(3, EnvelopeKind::Handshake);
    assert_eq!(world.result, Some(Ok(outcome(3, &[]))));
    assert_eq!(world.pending_at_c(), [Seq(1), Seq(2), Seq(3)]);
}

#[derive(Clone, Default)]
struct TestColdStorage(Arc<Mutex<TestColdState>>);

#[derive(Default)]
struct TestColdState {
    objects: HashMap<ColdKey, Vec<u8>>,
    lose_confirmation: bool,
    put_pause: Option<IoPause>,
    get_pause: Option<IoPause>,
}

struct IoPause {
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

const IO_TIMEOUT: Duration = Duration::from_secs(5);

impl IoPause {
    fn pair() -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (started, wait_for_io) = mpsc::channel();
        let (resume_io, release) = mpsc::channel();
        (Self { started, release }, wait_for_io, resume_io)
    }

    fn wait(self) {
        self.started.send(()).unwrap();
        self.release.recv_timeout(IO_TIMEOUT).unwrap();
    }
}

impl ColdStorage for TestColdStorage {
    fn put_once(&self, key: ColdKey, ciphertext: &[u8]) -> Result<(), PortError> {
        let pause = self.0.lock().unwrap().put_pause.take();
        if let Some(pause) = pause {
            pause.wait();
        }
        let mut state = self.0.lock().unwrap();
        if state
            .objects
            .entry(key)
            .or_insert_with(|| ciphertext.to_vec())
            != ciphertext
        {
            return Err(PortError("cold object conflict".into()));
        }
        if std::mem::take(&mut state.lose_confirmation) {
            return Err(PortError("unconfirmed write".into()));
        }
        Ok(())
    }

    fn get(&self, key: ColdKey) -> Result<Vec<u8>, PortError> {
        let pause = self.0.lock().unwrap().get_pause.take();
        if let Some(pause) = pause {
            pause.wait();
        }
        self.0
            .lock()
            .unwrap()
            .objects
            .get(&key)
            .cloned()
            .ok_or_else(|| PortError("cold object unavailable".into()))
    }

    fn delete(&self, key: ColdKey) -> Result<(), PortError> {
        self.0.lock().unwrap().objects.remove(&key);
        Ok(())
    }
}

#[when("冷端寫入暫停時 B 確認收到序號 2 且 C 讀取待收訊息")]
fn acknowledge_while_put_paused(world: &mut QueueWorld) {
    let (ack, pending) = with_paused_put(world, |world| {
        let ack = world.queue().ack(GROUP, B, Seq(2));
        let pending = world.pending_at_c();
        (ack, pending)
    });
    assert_eq!(ack, Ok(()));
    assert_eq!(pending, [Seq(1), Seq(2)]);
}

fn with_paused_put<T>(world: &mut QueueWorld, during_put: impl FnOnce(&mut QueueWorld) -> T) -> T {
    let mut writer = open_external(world);
    let (pause, started, resume) = IoPause::pair();
    world.cold.0.lock().unwrap().put_pause = Some(pause);
    let upload = thread::spawn(move || writer.maintain_cold_storage());
    started.recv_timeout(IO_TIMEOUT).unwrap();
    let result = during_put(world);
    resume.send(()).unwrap();
    assert_eq!(upload.join().unwrap(), Ok(true));
    result
}

#[when("冷端寫入暫停時 B 與 C 都確認收到序號 2")]
fn last_ack_while_put_paused(world: &mut QueueWorld) {
    let (ack_b, ack_c, maintenance) = with_paused_put(world, |world| {
        let ack_b = world.queue().ack(GROUP, B, Seq(2));
        let ack_c = world.queue().ack(GROUP, C, Seq(2));
        let maintenance = world.queue().maintain_cold_storage();
        (ack_b, ack_c, maintenance)
    });
    assert_eq!(ack_b, Ok(()));
    assert_eq!(ack_c, Ok(()));
    assert_eq!(maintenance, Ok(false));
}

#[then("上傳完成後下一輪仍能清理冷物件")]
fn finish_retirement_after_put(world: &mut QueueWorld) {
    assert_eq!(world.cold.0.lock().unwrap().objects.len(), 1);
    assert_eq!(world.queue().maintain_cold_storage(), Ok(true));
    assert!(world.cold.0.lock().unwrap().objects.is_empty());
    assert!(world.pending_at_c().is_empty());
}

#[when("冷端讀取暫停時 C 從另一連線確認收到序號 2 並清理冷物件")]
fn acknowledge_while_get_paused(world: &mut QueueWorld) {
    let reader = open_external(world);
    let (pause, started, resume) = IoPause::pair();
    world.cold.0.lock().unwrap().get_pause = Some(pause);
    let pending = thread::spawn(move || reader.pending(GROUP, C, 2));
    started.recv_timeout(IO_TIMEOUT).unwrap();

    let ack = world.queue().ack(GROUP, C, Seq(2));
    let retire = world.queue().maintain_cold_storage();
    resume.send(()).unwrap();
    let pending = pending.join().unwrap();
    assert_eq!(ack, Ok(()));
    assert_eq!(retire, Ok(true));
    assert!(world.cold.0.lock().unwrap().objects.is_empty());
    world.delivered = pending.unwrap();
}

#[then("暫停的讀取完成後 C 不會再次收到已確認的訊息")]
fn no_duplicate_after_ack(world: &mut QueueWorld) {
    assert!(world.delivered.is_empty());
    assert!(world.pending_at_c().is_empty());
}

#[when("冷儲存寫入後未回覆成功")]
fn lose_confirmation(world: &mut QueueWorld) {
    world.cold.0.lock().unwrap().lose_confirmation = true;
    assert_eq!(
        world.queue().maintain_cold_storage(),
        Err(QueueError::Unavailable)
    );
}

#[then("SQLite 仍保留序號 2 的密文")]
fn local_payload_retained(world: &mut QueueWorld) {
    assert_eq!(local_payload(world), Some(2_u128.to_be_bytes().to_vec()));
    assert_eq!(world.pending_at_c(), [Seq(1), Seq(2)]);
}

#[when("佇列重試冷儲存交接")]
fn retry_cold_handoff(world: &mut QueueWorld) {
    assert_eq!(world.queue().maintain_cold_storage(), Ok(true));
}

#[then("冷儲存只有一份序號 2 的密文")]
fn cold_object_count(world: &mut QueueWorld) {
    let key = ColdKey {
        group: GROUP,
        seq: Seq(2),
    };
    assert_eq!(world.cold.0.lock().unwrap().objects.len(), 1);
    assert_eq!(world.cold.get(key).unwrap(), 2_u128.to_be_bytes());
}

#[then("SQLite 已釋放序號 2 的密文")]
fn local_payload_released(world: &mut QueueWorld) {
    assert_eq!(local_payload(world), None);
}

#[then("C 仍能依原序號補收兩則訊息的密文")]
fn pending_cold_ciphertext(world: &mut QueueWorld) {
    let pending: Vec<_> = world
        .queue()
        .pending(GROUP, C, 2)
        .unwrap()
        .into_iter()
        .map(|(seq, envelope)| (seq, envelope.ciphertext))
        .collect();
    assert_eq!(
        pending,
        [
            (Seq(1), 1_u128.to_be_bytes().to_vec()),
            (Seq(2), 2_u128.to_be_bytes().to_vec())
        ]
    );
}

fn local_payload(world: &QueueWorld) -> Option<Vec<u8>> {
    world
        .inspect
        .as_ref()
        .unwrap()
        .query_row(
            "SELECT ciphertext FROM queue_application WHERE seq = 2",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn outcome(seq: u64, cold: &[DeviceId]) -> AppendOutcome {
    AppendOutcome {
        seq: Seq(seq),
        cold_recipients: cold.to_vec(),
    }
}
