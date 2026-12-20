//! Gateway scenarios (features/gateway.feature). Domain scenarios drive the
//! `sovra_gateway` core with in-memory adapters and a fake clock; the log
//! scenario runs the server driver over an in-memory transport.

pub(crate) mod doubles;

use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex, OnceLock},
};

use cucumber::{given, then, when};
use doubles::{
    Connector, FakeAccounts, FakeDevices, MemoryClient, MemoryQueue, MemoryTransport, TestOutbox,
};
use ed25519_dalek::{Signer, SigningKey};
use sovra_bdd::FakeClock;
use sovra_gateway::{connect_message, Account, Challenge, DeviceKey, Gateway, Limits, SessionId};
use sovra_ports::server::{ChallengeNonce, DeviceSignature, Frame, Refusal, SessionToken};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::Queue;
use sovra_sequencer::{InMemorySequencer, Leaf, LeafKind, MembershipLimits, Sequencer};
use sovra_server::gateway::{outbox_capacity, wire, Driver, Settings};

type Core = Gateway<MemoryQueue, InMemorySequencer, FakeDevices, FakeAccounts, TestOutbox>;

fn padded(alias: &str) -> u128 {
    let bytes = alias.as_bytes();
    assert!(bytes.len() <= 15, "alias too long");
    let mut padded = [0_u8; 16];
    padded[0] = 0x5A;
    padded[1..=bytes.len()].copy_from_slice(bytes);
    u128::from_be_bytes(padded)
}

fn device_id(alias: &str) -> DeviceId {
    DeviceId(padded(alias))
}

fn group_id(alias: &str) -> GroupId {
    GroupId(padded(alias))
}

fn message_id(alias: &str) -> MessageId {
    MessageId(padded(alias))
}

fn token(account: &str) -> SessionToken {
    SessionToken(padded(account).to_be_bytes())
}

fn alias_of(id: MessageId, aliases: &HashMap<MessageId, String>) -> String {
    aliases
        .get(&id)
        .cloned()
        .unwrap_or_else(|| format!("{id:?}"))
}

struct Connection {
    outbox: TestOutbox,
    session: Option<SessionId>,
}

#[derive(Default)]
struct Setup {
    devices: Vec<(String, String)>,
    groups: Vec<(String, Vec<String>)>,
}

#[derive(cucumber::World)]
#[world(init = Self::new)]
pub struct GatewayWorld {
    setup: Setup,
    limits: Limits,
    core: Option<Core>,
    clock: u64,
    keys: HashMap<String, SigningKey>,
    accounts: HashMap<String, String>,
    messages: HashMap<MessageId, String>,
    connections: HashMap<String, Connection>,
    probe: Option<TestOutbox>,
    admitted: Vec<bool>,
    batched: Vec<(Seq, String)>,
    max_queued: usize,
    driver: Option<DriverHarness>,
}

impl std::fmt::Debug for GatewayWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayWorld")
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl GatewayWorld {
    fn new() -> Self {
        Self {
            setup: Setup::default(),
            limits: Limits::default(),
            core: None,
            clock: 1_000,
            keys: HashMap::new(),
            accounts: HashMap::new(),
            messages: HashMap::new(),
            connections: HashMap::new(),
            probe: None,
            admitted: vec![],
            batched: vec![],
            max_queued: 0,
            driver: None,
        }
    }

    fn key(&self, alias: &str) -> &SigningKey {
        self.keys.get(alias).expect("known device")
    }

    fn build_backend(&self) -> (MemoryQueue, InMemorySequencer, FakeDevices, FakeAccounts) {
        let mut devices = FakeDevices::default();
        let mut accounts = FakeAccounts::default();
        let mut leaves = vec![];
        for (device, account) in &self.setup.devices {
            devices.approve(
                device_id(device),
                DeviceKey {
                    account: Account(padded(account)),
                    signing_key: self.key(device).verifying_key().to_bytes(),
                },
            );
            accounts.sign_in(token(account), Account(padded(account)));
            leaves.push(Leaf {
                device: device_id(device),
                kind: LeafKind::Member,
            });
        }
        let mut sequencer = InMemorySequencer::new(MembershipLimits::default(), leaves);
        let mut queue = MemoryQueue::default();
        for (group, members) in &self.setup.groups {
            let ids: Vec<_> = members.iter().map(|alias| device_id(alias)).collect();
            sequencer
                .create_group(group_id(group), ids[0], &ids)
                .unwrap();
            for id in ids {
                queue.add_member(group_id(group), id).unwrap();
            }
        }
        (queue, sequencer, devices, accounts)
    }

    fn core(&mut self) -> &mut Core {
        if self.core.is_none() {
            let (queue, sequencer, devices, accounts) = self.build_backend();
            self.core = Some(Gateway::new(
                queue,
                sequencer,
                devices,
                accounts,
                self.limits,
            ));
        }
        self.core.as_mut().unwrap()
    }

    /// Open a connection the way the driver does: admit, then send a challenge.
    fn open(&mut self) -> (Challenge, ChallengeNonce, TestOutbox) {
        let now = self.clock;
        let core = self.core();
        assert!(core.admit(now), "connection rate limit");
        let challenge = core.challenge(now).unwrap();
        let Frame::Challenge(nonce) = challenge.frame() else {
            unreachable!()
        };
        let outbox = TestOutbox::new(outbox_capacity(self.limits, Settings::default()).0);
        outbox.record(challenge.frame());
        (challenge, nonce, outbox)
    }

    fn answer(
        &mut self,
        challenge: Challenge,
        outbox: &TestOutbox,
        frame: Frame,
    ) -> Option<SessionId> {
        let now = self.clock;
        match self
            .core()
            .authenticate(challenge, frame, outbox.clone(), now)
        {
            Ok(id) => Some(id),
            Err(refusal) => {
                outbox.record(Frame::Refused(refusal));
                outbox.close();
                None
            }
        }
    }

    fn proof(&self, nonce: &ChallengeNonce, account: &str, device: &str, signer: &str) -> Frame {
        let id = device_id(device);
        let signature = self.key(signer).sign(&connect_message(nonce, id));
        Frame::Authenticate {
            session: token(account),
            device: id,
            signature: DeviceSignature(signature.to_bytes()),
        }
    }

    fn account_of(&self, device: &str) -> String {
        self.accounts
            .get(device)
            .cloned()
            .expect("device has an account")
    }

    fn connect(&mut self, device: &str) -> Option<SessionId> {
        let (challenge, nonce, outbox) = self.open();
        let proof = self.proof(&nonce, &self.account_of(device), device, device);
        let session = self.answer(challenge, &outbox, proof);
        self.connections.insert(
            device.to_owned(),
            Connection {
                outbox: outbox.clone(),
                session,
            },
        );
        self.probe = Some(outbox);
        session
    }

    fn handle(&mut self, device: &str, frame: Frame) {
        let session = self.connection(device).session.expect("authenticated");
        self.core().handle(session, frame);
    }

    fn connection(&self, device: &str) -> &Connection {
        self.connections
            .get(device)
            .expect("device has a connection")
    }

    fn envelope(&mut self, alias: &str, sender: &str, kind: EnvelopeKind, epoch: u64) -> Envelope {
        let group = self.group();
        self.envelope_in(group, alias, sender, kind, epoch)
    }

    fn envelope_in(
        &mut self,
        group: GroupId,
        alias: &str,
        sender: &str,
        kind: EnvelopeKind,
        epoch: u64,
    ) -> Envelope {
        let id = message_id(alias);
        self.messages.insert(id, alias.to_owned());
        Envelope {
            id,
            group,
            sender: device_id(sender),
            kind,
            epoch: Epoch(epoch),
            ciphertext: format!("opaque:{alias}").into_bytes(),
        }
    }

    fn group(&self) -> GroupId {
        group_id(&self.setup.groups.first().expect("group").0)
    }

    fn deliveries(&self, device: &str) -> Vec<(Seq, Epoch, Envelope)> {
        self.connection(device)
            .outbox
            .frames()
            .into_iter()
            .filter_map(|frame| match frame {
                Frame::Deliver {
                    seq,
                    epoch_bound,
                    envelope,
                } => Some((seq, epoch_bound, envelope)),
                _ => None,
            })
            .collect()
    }

    fn delivery(&self, device: &str, alias: &str) -> (Seq, Epoch, Envelope) {
        self.deliveries(device)
            .into_iter()
            .find(|(_, _, envelope)| envelope.id == message_id(alias))
            .unwrap_or_else(|| panic!("{device} did not receive {alias}"))
    }

    fn probe(&self) -> &TestOutbox {
        self.probe.as_ref().expect("a connection was opened")
    }
}

fn quoted(list: &str) -> Vec<String> {
    list.split('、')
        .map(|item| item.trim().trim_matches('"').to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

fn last_refusal(frames: &[Frame]) -> Option<Refusal> {
    match frames.last() {
        Some(Frame::Refused(refusal)) => Some(*refusal),
        _ => None,
    }
}

fn refusal(label: &str) -> Refusal {
    match label {
        "未授權" => Refusal::Unauthorized,
        "忙碌" => Refusal::Busy,
        "格式錯誤" => Refusal::Invalid,
        other => panic!("unknown refusal {other}"),
    }
}

#[given(regex = r#"^帳號 "(\S+)" 有已核准的裝置 (.+)$"#)]
fn approved_devices(world: &mut GatewayWorld, account: String, devices: String) {
    for device in devices
        .split(" 與 ")
        .map(|alias| alias.trim_matches('"').to_owned())
    {
        let seed = (world.keys.len() + 1) as u8;
        world
            .keys
            .insert(device.clone(), SigningKey::from_bytes(&[seed; 32]));
        world.accounts.insert(device.clone(), account.clone());
        world.setup.devices.push((device, account.clone()));
    }
}

#[given(regex = r#"^群組 "(\w+)" 在 epoch 0，成員是 (.+)$"#)]
fn define_group(world: &mut GatewayWorld, group: String, members: String) {
    assert!(world.core.is_none(), "define groups before connecting");
    world.setup.groups.push((group, quoted(&members)));
}

#[given(regex = r"^每條連線的未確認上限是 (\d+) 則$")]
fn unacked_limit(world: &mut GatewayWorld, deliveries: usize) {
    assert!(world.core.is_none(), "set limits before connecting");
    world.limits.max_unacked = deliveries;
}

#[given(regex = r"^每批遞送上限是 (\d+) 則$")]
fn batch_limit(world: &mut GatewayWorld, batch: usize) {
    assert!(world.core.is_none(), "set limits before connecting");
    world.limits.batch = batch;
}

#[given(regex = r"^每秒新連線上限是 (\d+)$")]
fn connection_rate(world: &mut GatewayWorld, per_second: u32) {
    assert!(world.core.is_none(), "set limits before connecting");
    world.limits.connections_per_second = per_second;
}

#[given(regex = r#"^"(\w+)" 連線並通過裝置挑戰$"#)]
#[when(regex = r#"^"(\w+)" 連線並通過裝置挑戰$"#)]
fn connect(world: &mut GatewayWorld, device: String) {
    assert!(world.connect(&device).is_some(), "{device} was refused");
    assert_eq!(world.connection(&device).outbox.frames()[1], Frame::Ready);
}

#[given(regex = r#"^"(\w+)" 要求續傳群組 "(\w+)"$"#)]
#[when(regex = r#"^"(\w+)" 要求續傳群組 "(\w+)"$"#)]
fn resume(world: &mut GatewayWorld, device: String, group: String) {
    world.handle(
        &device,
        Frame::Resume {
            group: group_id(&group),
        },
    );
}

#[when(regex = r#"^"(\w+)" 要求續傳群組 "(\w+)"，每收到一批就確認$"#)]
fn resume_in_batches(world: &mut GatewayWorld, device: String, group: String) {
    let group = group_id(&group);
    world.handle(&device, Frame::Resume { group });
    let mut seen = 0;
    loop {
        let deliveries = world.deliveries(&device);
        let batch = &deliveries[seen..];
        assert!(batch.len() <= world.limits.batch, "batch over limit");
        let Some((last, _, _)) = batch.last().cloned() else {
            break;
        };
        for (seq, _, envelope) in batch {
            let alias = alias_of(envelope.id, &world.messages);
            world.batched.push((*seq, alias));
        }
        seen = deliveries.len();
        world.handle(&device, Frame::Ack { group, upto: last });
    }
}

#[given(regex = r#"^"(\w+)" 送出一般訊息 "(\w+)"$"#)]
#[when(regex = r#"^"(\w+)" 送出一般訊息 "(\w+)"$"#)]
fn send(world: &mut GatewayWorld, device: String, alias: String) {
    let envelope = world.envelope(&alias, &device, EnvelopeKind::Application, 0);
    world.handle(&device, Frame::Send(envelope));
}

#[when(regex = r#"^"(\w+)" 送出宣稱 epoch (\d+) 的一般訊息 "(\w+)"$"#)]
fn send_claiming(world: &mut GatewayWorld, device: String, epoch: u64, alias: String) {
    let envelope = world.envelope(&alias, &device, EnvelopeKind::Application, epoch);
    world.handle(&device, Frame::Send(envelope));
}

#[when(regex = r#"^"(\w+)" 送出寄件者標示為 "(\w+)" 的一般訊息 "(\w+)"$"#)]
fn send_as(world: &mut GatewayWorld, device: String, sender: String, alias: String) {
    let envelope = world.envelope(&alias, &sender, EnvelopeKind::Application, 0);
    world.handle(&device, Frame::Send(envelope));
}

#[when(regex = r#"^"(\w+)" 送出 (\d+) 則一般訊息$"#)]
fn send_many(world: &mut GatewayWorld, device: String, count: usize) {
    for n in 1..=count {
        send(world, device.clone(), format!("n{n}"));
    }
}

#[when(regex = r#"^"(\w+)" 送出在 epoch (\d+) 做的 commit "(\w+)"$"#)]
fn commit(world: &mut GatewayWorld, device: String, epoch: u64, alias: String) {
    let envelope = world.envelope(&alias, &device, EnvelopeKind::Handshake, epoch);
    world.handle(
        &device,
        Frame::Commit {
            envelope,
            add: vec![],
            remove: vec![],
        },
    );
}

#[when(regex = r#"^"(\w+)" 確認收到群組 "(\w+)" 的序號 (\d+)$"#)]
fn ack(world: &mut GatewayWorld, device: String, group: String, upto: u64) {
    world.handle(
        &device,
        Frame::Ack {
            group: group_id(&group),
            upto: Seq(upto),
        },
    );
}

#[when(regex = r#"^"(\w+)" 斷線$"#)]
fn disconnect(world: &mut GatewayWorld, device: String) {
    let connection = world.connections.remove(&device).expect("connected");
    if let Some(session) = connection.session {
        world.core().detach(session);
    }
}

#[given(regex = r#"^"(\w+)" 停止讀取$"#)]
#[when(regex = r#"^"(\w+)" 停止讀取$"#)]
fn stop_reading(world: &mut GatewayWorld, device: String) {
    world.connection(&device).outbox.stop_reading();
}

#[when(regex = r#"^撤銷 "(\w+)"，佇列尚未清理$"#)]
fn revoke(world: &mut GatewayWorld, device: String) {
    // The directory and the leaf registry change in one metadata
    // transaction; the queue is cleaned later (ADR-0002, #51).
    let core = world.core();
    core.devices().revoke(device_id(&device));
    core.sequencer().retire(device_id(&device));
}

#[when(regex = r#"^"(\w+)" 以自己的金鑰回應新連線的挑戰$"#)]
fn reconnect_after_revocation(world: &mut GatewayWorld, device: String) {
    assert!(world.connect(&device).is_none());
}

#[when(regex = r#"^"(\w+)" 開啟連線，未回應挑戰就送出(.+)$"#)]
fn skip_challenge(world: &mut GatewayWorld, _device: String, frame: String) {
    let group = world.group();
    let frame = if frame.starts_with("續傳群組") {
        Frame::Resume { group }
    } else if let Some(upto) = frame.strip_prefix("確認收到序號 ") {
        Frame::Ack {
            group,
            upto: Seq(upto.parse().unwrap()),
        }
    } else {
        let alias = frame.trim_start_matches("一般訊息 ").trim_matches('"');
        Frame::Send(world.envelope(alias, "B1", EnvelopeKind::Application, 0))
    };
    let (challenge, _, outbox) = world.open();
    assert!(world.answer(challenge, &outbox, frame).is_none());
    world.probe = Some(outbox);
}

#[when(regex = r#"^"(\w+)" 以 "(\w+)" 的裝置識別回應挑戰，但用自己的金鑰簽署$"#)]
fn impersonate(world: &mut GatewayWorld, signer: String, claimed: String) {
    let (challenge, nonce, outbox) = world.open();
    let proof = world.proof(&nonce, &world.account_of(&signer), &claimed, &signer);
    assert!(world.answer(challenge, &outbox, proof).is_none());
    world.probe = Some(outbox);
}

#[when(regex = r#"^"(\w+)" 的新連線遇到(.+)$"#)]
fn failing_answer(world: &mut GatewayWorld, device: String, case: String) {
    let account = world.account_of(&device);
    let (challenge, nonce, outbox) = world.open();
    let answer = match case.as_str() {
        "重播先前連線的簽章" => {
            let (earlier, earlier_nonce, earlier_outbox) = world.open();
            let proof = world.proof(&earlier_nonce, &account, &device, &device);
            let session = world.answer(earlier, &earlier_outbox, proof.clone());
            world.core().detach(session.expect("first answer is valid"));
            proof
        }
        "挑戰逾時後才回應" => {
            world.clock += world.limits.challenge_ttl_secs;
            world.proof(&nonce, &account, &device, &device)
        }
        "以錯誤的金鑰簽署" => {
            let stranger = SigningKey::from_bytes(&[0xEE; 32]);
            let signature = stranger.sign(&connect_message(&nonce, device_id(&device)));
            Frame::Authenticate {
                session: token(&account),
                device: device_id(&device),
                signature: DeviceSignature(signature.to_bytes()),
            }
        }
        "使用其他帳號的工作階段" => world.proof(&nonce, "乙", &device, &device),
        "使用已失效的工作階段" => world.proof(&nonce, "已登出", &device, &device),
        "已撤銷的裝置" => {
            revoke(world, device.clone());
            world.proof(&nonce, &account, &device, &device)
        }
        "通過後再次回應挑戰" => {
            let proof = world.proof(&nonce, &account, &device, &device);
            let session = world.answer(challenge, &outbox, proof.clone());
            world
                .core()
                .handle(session.expect("first answer is valid"), proof);
            world.probe = Some(outbox);
            return;
        }
        other => panic!("unknown case {other}"),
    };
    assert!(world.answer(challenge, &outbox, answer).is_none());
    world.probe = Some(outbox);
}

#[then(regex = r#"^"(\w+)" 收到 "(\w+)" 存於序號 (\d+) 的確認$"#)]
fn accepted(world: &mut GatewayWorld, device: String, alias: String, seq: u64) {
    let frames = world.connection(&device).outbox.frames();
    let id = message_id(&alias);
    let answers: Vec<_> = frames
        .iter()
        .filter(|frame| matches!(frame, Frame::Accepted { id: got, .. } if *got == id))
        .collect();
    assert!(
        !answers.is_empty(),
        "{device} got no answer for {alias}: {frames:?}"
    );
    for answer in answers {
        assert_eq!(answer, &Frame::Accepted { id, seq: Seq(seq) });
    }
}

#[then(regex = r#"^"(\w+)" 兩次都收到 "(\w+)" 存於序號 (\d+) 的確認$"#)]
fn accepted_twice(world: &mut GatewayWorld, device: String, alias: String, seq: u64) {
    let id = message_id(&alias);
    let answers: Vec<_> = world
        .connection(&device)
        .outbox
        .frames()
        .into_iter()
        .filter(|frame| match frame {
            Frame::Accepted { id: got, .. }
            | Frame::Conflict { id: got, .. }
            | Frame::Rejected { id: got, .. } => *got == id,
            _ => false,
        })
        .collect();
    assert_eq!(answers, vec![Frame::Accepted { id, seq: Seq(seq) }; 2]);
}

#[then(regex = r#"^"(\w+)" 收到 "(\w+)" 的衝突回應，目前 epoch 為 (\d+)$"#)]
fn conflict(world: &mut GatewayWorld, device: String, alias: String, epoch: u64) {
    let frames = world.connection(&device).outbox.frames();
    assert!(frames.contains(&Frame::Conflict {
        id: message_id(&alias),
        current: Epoch(epoch),
    }));
}

#[then(regex = r#"^"(\w+)" 這條連線收到的遞送依序是 (.+)$"#)]
fn delivered_in_order(world: &mut GatewayWorld, device: String, expected: String) {
    let got: Vec<_> = world
        .deliveries(&device)
        .into_iter()
        .map(|(_, _, envelope)| alias_of(envelope.id, &world.messages))
        .collect();
    assert_eq!(got, quoted(&expected));
    let seqs: Vec<_> = world.deliveries(&device).iter().map(|d| d.0).collect();
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]), "{seqs:?}");
}

#[then(regex = r#"^"(\w+)" 這條連線沒有收到任何遞送$"#)]
fn no_delivery_for(world: &mut GatewayWorld, device: String) {
    assert!(world.deliveries(&device).is_empty());
}

#[then("這條連線沒有收到任何遞送")]
fn no_delivery_on_probe(world: &mut GatewayWorld) {
    let frames = world.probe().frames();
    assert!(
        !frames
            .iter()
            .any(|frame| matches!(frame, Frame::Deliver { .. })),
        "{frames:?}"
    );
}

#[then(regex = r#"^"(\w+)" 的連線以「(\S+)」關閉$"#)]
fn closed_with(world: &mut GatewayWorld, device: String, label: String) {
    let connection = world.connection(&device);
    assert!(connection.outbox.is_closed());
    assert_eq!(
        last_refusal(&connection.outbox.frames()),
        Some(refusal(&label))
    );
    let session = connection.session.expect("was authenticated");
    assert!(!world.core().is_attached(session));
}

#[then(regex = r"^這條連線以「(\S+)」關閉$")]
fn probe_closed_with(world: &mut GatewayWorld, label: String) {
    assert!(world.probe().is_closed());
    assert_eq!(last_refusal(&world.probe().frames()), Some(refusal(&label)));
}

#[then(regex = r#"^"(\w+)" 的連線因停滯逾時被關閉$"#)]
fn closed_on_overflow(world: &mut GatewayWorld, device: String) {
    let connection = world.connection(&device);
    assert!(connection.outbox.is_closed());
    assert_eq!(last_refusal(&connection.outbox.frames()), None);
    let session = connection.session.unwrap();
    assert!(!world.core().is_attached(session));
}

#[then(regex = r#"^"(\w+)" 依序收到全部 (\d+) 則訊息，沒有遺漏或重複$"#)]
fn received_everything(world: &mut GatewayWorld, _device: String, count: u64) {
    let expected: Vec<_> = (1..=count).map(|n| (Seq(n), format!("n{n}"))).collect();
    assert_eq!(world.batched, expected);
}

#[then(regex = r#"^"(\w+)" 在群組 "(\w+)" 的游標是 (\d+)$"#)]
fn cursor(world: &mut GatewayWorld, device: String, group: String, seq: u64) {
    let cursor = world
        .core()
        .queue()
        .cursor(group_id(&group), device_id(&device));
    assert_eq!(cursor, Some(Seq(seq)));
}

#[then(regex = r#"^佇列仍為 "(\w+)" 保留 (\d+) 則待收密文$"#)]
fn still_pending(world: &mut GatewayWorld, device: String, count: usize) {
    let group = world.group();
    let pending = world
        .core()
        .queue()
        .pending(group, device_id(&device), 100)
        .unwrap();
    assert_eq!(pending.len(), count);
}

#[then(regex = r#"^群組 "(\w+)" 的佇列共有 (\d+) 則密文$"#)]
fn queue_size(world: &mut GatewayWorld, group: String, count: usize) {
    assert_eq!(world.core().queue().len(group_id(&group)), count);
}

#[then(regex = r#"^群組 "(\w+)" 在 sequencer 的 epoch 是 (\d+)$"#)]
fn sequencer_epoch(world: &mut GatewayWorld, group: String, epoch: u64) {
    assert_eq!(
        world.core().sequencer().epoch(group_id(&group)),
        Ok(Epoch(epoch))
    );
}

#[when(regex = r"^同一秒內開啟 (\d+) 條新連線$")]
fn burst(world: &mut GatewayWorld, count: usize) {
    let now = world.clock;
    world.admitted = (0..count).map(|_| world.core().admit(now)).collect();
}

#[then(regex = r"^前 (\d+) 條取得挑戰，第 (\d+) 條以「忙碌」拒絕$")]
fn burst_result(world: &mut GatewayWorld, admitted: usize, refused: usize) {
    assert_eq!(world.admitted.len(), refused);
    assert!(world.admitted[..admitted].iter().all(|ok| *ok));
    assert!(!world.admitted[refused - 1]);
}

#[when(regex = r"^時間經過 (\d+) 秒$")]
fn advance(world: &mut GatewayWorld, seconds: u64) {
    // The driver sweeps once per second; one sweep before and one after
    // the interval covers the stall timer.
    let before = world.clock;
    world.core().sweep(before);
    world.clock += seconds;
    let now = world.clock;
    world.core().sweep(now);
}

#[then("新開的連線可以取得挑戰")]
fn admitted_again(world: &mut GatewayWorld) {
    let now = world.clock;
    assert!(world.core().admit(now));
    assert!(world.core().challenge(now).is_ok());
}

#[then("這條連線的拒絕與未知裝置的拒絕完全相同")]
fn uniform_refusal(world: &mut GatewayWorld) {
    let probe = world.probe().frames();
    let (challenge, nonce, outbox) = world.open();
    let stranger = SigningKey::from_bytes(&[0xDD; 32]);
    let unknown = DeviceId(0xDEAD);
    let answer = Frame::Authenticate {
        session: token("甲"),
        device: unknown,
        signature: DeviceSignature(stranger.sign(&connect_message(&nonce, unknown)).to_bytes()),
    };
    assert!(world.answer(challenge, &outbox, answer).is_none());
    let baseline = outbox.frames().last().cloned().unwrap();
    let got = probe.last().cloned().unwrap();
    assert_eq!(got, baseline);
    assert_eq!(wire::encode(&got), wire::encode(&baseline));
    assert_eq!(baseline, Frame::Refused(Refusal::Unauthorized));
}

#[then(regex = r#"^"(\w+)" 收到 "(\w+)" 的遞送，epoch 上限是 (\d+)$"#)]
fn epoch_bound(world: &mut GatewayWorld, device: String, alias: String, bound: u64) {
    let (_, epoch_bound, _) = world.delivery(&device, &alias);
    assert_eq!(epoch_bound, Epoch(bound));
}

#[then(regex = r#"^"(\w+)" 宣稱的 epoch 超過遞送附上的上限$"#)]
fn claim_exceeds_bound(world: &mut GatewayWorld, alias: String) {
    let (_, bound, envelope) = world.delivery("B1", &alias);
    assert!(envelope.epoch > bound);
}

#[then(
    regex = r#"^"(\w+)" 收到的 "(\w+)" 標示為(交握|一般訊息)，應交給 (applyCommit|receiveMessage)$"#
)]
fn routed_by_kind(
    world: &mut GatewayWorld,
    device: String,
    alias: String,
    kind: String,
    handler: String,
) {
    let (_, _, envelope) = world.delivery(&device, &alias);
    let expected = if kind == "交握" {
        EnvelopeKind::Handshake
    } else {
        EnvelopeKind::Application
    };
    assert_eq!(envelope.kind, expected);
    assert_eq!(
        handler == "applyCommit",
        envelope.kind == EnvelopeKind::Handshake
    );
}

// ---- Driver over an in-memory transport, with captured logs ----

struct DriverHarness {
    connector: Connector,
    serve: tokio::task::JoinHandle<()>,
    secrets: Vec<Vec<u8>>,
}

impl Drop for DriverHarness {
    fn drop(&mut self) {
        self.serve.abort();
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one log capture");
        logs
    })
}

#[given("gateway 經由記憶體傳輸執行並記錄 log")]
async fn run_driver(world: &mut GatewayWorld) {
    captured_logs();
    let (queue, sequencer, devices, accounts) = world.build_backend();
    let driver = Driver::new(
        Gateway::new(queue, sequencer, devices, accounts, world.limits),
        Arc::new(FakeClock::new(world.clock)),
        Settings::default(),
    );
    let (transport, connector) = MemoryTransport::new();
    let serve = tokio::spawn(async move {
        driver.serve(transport).await;
    });
    world.driver = Some(DriverHarness {
        connector,
        serve,
        secrets: vec![],
    });
}

async fn next_frame(client: &mut MemoryClient) -> Frame {
    client.recv.recv().await.expect("server frame")
}

#[when(regex = r#"^"(\w+)" 經由傳輸(連線並通過裝置挑戰|以錯誤的金鑰再連線一次)$"#)]
async fn driver_connect(world: &mut GatewayWorld, device: String, case: String) {
    let harness = world.driver.as_ref().expect("driver");
    let mut client = harness.connector.connect();
    let Frame::Challenge(nonce) = next_frame(&mut client).await else {
        panic!("expected a challenge");
    };
    let signer = if case.starts_with("連線") {
        world.key(&device).clone()
    } else {
        SigningKey::from_bytes(&[0xEE; 32])
    };
    let signature = signer.sign(&connect_message(&nonce, device_id(&device)));
    let session = token(&world.account_of(&device));
    client
        .send
        .send(Frame::Authenticate {
            session,
            device: device_id(&device),
            signature: DeviceSignature(signature.to_bytes()),
        })
        .unwrap();
    let expected = if case.starts_with("連線") {
        Frame::Ready
    } else {
        Frame::Refused(Refusal::Unauthorized)
    };
    assert_eq!(next_frame(&mut client).await, expected);
    let harness = world.driver.as_mut().unwrap();
    harness.secrets.push(nonce.0.to_vec());
    harness.secrets.push(signature.to_bytes().to_vec());
    harness.secrets.push(session.0.to_vec());
    drop(client);
    tokio::task::yield_now().await;
}

#[then("log 記錄了連線結果")]
fn logs_written(_world: &mut GatewayWorld) {
    let text = String::from_utf8(captured_logs().0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("gateway connection authenticated"), "{text}");
    assert!(text.contains("gateway authentication refused"), "{text}");
}

#[then("log 不含挑戰、簽章或工作階段的位元組")]
fn logs_clean(world: &mut GatewayWorld) {
    let text = String::from_utf8(captured_logs().0.lock().unwrap().clone()).unwrap();
    let lower = text.to_lowercase();
    let harness = world.driver.as_ref().unwrap();
    assert_eq!(harness.secrets.len(), 6);
    for secret in &harness.secrets {
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        let window = &secret[..6];
        let spaced = window
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let packed = window
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        assert!(!lower.contains(&hex[..12]), "hex leaked");
        assert!(!text.contains(&spaced), "byte list leaked");
        assert!(!text.contains(&packed), "byte list leaked");
    }
}

#[when(regex = r#"^"(\w+)" 送出在 epoch (\d+) 做的 commit "(\w+)"，加入 "(\w+)" 並移除 "(\w+)"$"#)]
fn commit_with_change(
    world: &mut GatewayWorld,
    device: String,
    epoch: u64,
    alias: String,
    added: String,
    removed: String,
) {
    let envelope = world.envelope(&alias, &device, EnvelopeKind::Handshake, epoch);
    world.handle(
        &device,
        Frame::Commit {
            envelope,
            add: vec![device_id(&added)],
            remove: vec![device_id(&removed)],
        },
    );
}

#[given("佇列下一次寫入 commit 會失敗")]
fn fail_next_commit(world: &mut GatewayWorld) {
    world.core().queue().fail_next_commit = true;
}

#[then(regex = r#"^"(\w+)" 收到 "(\w+)" 暫時無法保存的回應$"#)]
fn unavailable(world: &mut GatewayWorld, device: String, alias: String) {
    let id = message_id(&alias);
    let frames = world.connection(&device).outbox.frames();
    assert!(frames.contains(&Frame::Rejected {
        id,
        reason: sovra_ports::server::SendRejection::Unavailable,
    }));
    assert!(
        !frames
            .iter()
            .any(|frame| matches!(frame, Frame::Accepted { id: got, .. } if *got == id)),
        "{frames:?}"
    );
}

#[then(regex = r#"^"(\w+)" (是|不是)群組 "(\w+)" 的佇列成員$"#)]
fn queue_member(world: &mut GatewayWorld, device: String, is: String, group: String) {
    let member = world
        .core()
        .queue()
        .is_member(group_id(&group), device_id(&device));
    assert_eq!(member, is == "是");
}

#[then(regex = r#"^"(\w+)" 收到群組 "(\w+)" 的非成員回應$"#)]
fn not_member(world: &mut GatewayWorld, device: String, group: String) {
    let frames = world.connection(&device).outbox.frames();
    assert!(frames.contains(&Frame::NotMember {
        group: group_id(&group)
    }));
}

#[then(regex = r#"^"(\w+)" 的連線仍開啟，送出緩衝沒有超過未確認上限$"#)]
fn open_within_window(world: &mut GatewayWorld, device: String) {
    still_open(world, device.clone());
    let queued = world.connection(&device).outbox.queued();
    assert!(queued > 0 && queued <= world.limits.max_unacked, "{queued}");
}

#[then(regex = r#"^"(\w+)" 的連線仍開啟$"#)]
fn still_open(world: &mut GatewayWorld, device: String) {
    let connection = world.connection(&device);
    assert!(!connection.outbox.is_closed());
    let session = connection.session.unwrap();
    assert!(world.core().is_attached(session));
}

#[when(
    regex = r#"^"(\w+)" 送出 (\d+) 則一般訊息，"(\w+)" 每次只讀一則並確認，期間時間經過 (\d+) 秒$"#
)]
fn slow_reader(
    world: &mut GatewayWorld,
    sender: String,
    count: usize,
    reader: String,
    seconds: u64,
) {
    let group = world.group();
    world.connection(&reader).outbox.stop_reading();
    let read_and_ack = |world: &mut GatewayWorld| -> bool {
        let Some(Frame::Deliver { seq, envelope, .. }) =
            world.connection(&reader).outbox.read_one()
        else {
            return false;
        };
        let alias = alias_of(envelope.id, &world.messages);
        world.batched.push((seq, alias));
        world.handle(&reader, Frame::Ack { group, upto: seq });
        true
    };
    for n in 1..=count {
        send(world, sender.clone(), format!("n{n}"));
        // Bandwidth-limited: the reader takes a long time per delivery,
        // so the window stays full between its acknowledgements.
        if n % 2 == 0 {
            advance(world, seconds);
            read_and_ack(world);
        }
    }
    while read_and_ack(world) {
        advance(world, seconds);
    }
}

#[when(regex = r#"^"(\w+)" 在群組 "(\w+)" 送出 (\d+) 則一般訊息$"#)]
fn send_many_in(world: &mut GatewayWorld, device: String, group: String, count: usize) {
    for n in 1..=count {
        let envelope = world.envelope_in(
            group_id(&group),
            &format!("{group}{n}"),
            &device,
            EnvelopeKind::Application,
            0,
        );
        world.handle(&device, Frame::Send(envelope));
    }
}

#[when(regex = r#"^"(\w+)" 每次只讀一則並逐則確認，直到沒有遞送$"#)]
fn read_one_by_one(world: &mut GatewayWorld, device: String) {
    world.connection(&device).outbox.stop_reading();
    loop {
        let outbox = world.connection(&device).outbox.clone();
        world.max_queued = world.max_queued.max(outbox.queued());
        let Some(frame) = outbox.read_one() else {
            break;
        };
        let Frame::Deliver { seq, envelope, .. } = frame else {
            continue;
        };
        let alias = alias_of(envelope.id, &world.messages);
        world.batched.push((seq, alias));
        world.handle(
            &device,
            Frame::Ack {
                group: envelope.group,
                upto: seq,
            },
        );
    }
}

#[then(regex = r#"^"(\w+)" 從群組 "(\w+)" 與 "(\w+)" 各依序收到 (\d+) 則，沒有遺漏或重複$"#)]
fn received_per_group(
    world: &mut GatewayWorld,
    _device: String,
    first: String,
    second: String,
    count: u64,
) {
    for group in [first, second] {
        let got: Vec<_> = world
            .batched
            .iter()
            .filter(|(_, alias)| alias.starts_with(group.as_str()))
            .cloned()
            .collect();
        let expected: Vec<_> = (1..=count)
            .map(|n| (Seq(n), format!("{group}{n}")))
            .collect();
        assert_eq!(got, expected, "group {group}");
    }
    assert_eq!(world.batched.len() as u64, 2 * count);
}

#[then(regex = r"^送出緩衝裡的遞送從未超過 (\d+) 則$")]
fn never_over_window(world: &mut GatewayWorld, deliveries: usize) {
    assert!(world.max_queued > 0);
    assert!(world.max_queued <= deliveries, "{}", world.max_queued);
}

#[then(regex = r#"^群組 "(\w+)" 與 "(\w+)" 輪流補送，前 (\d+) 則遞送兩個群組都有$"#)]
fn interleaved(world: &mut GatewayWorld, first: String, second: String, within: usize) {
    let head = &world.batched[..within];
    for group in [first, second] {
        assert!(
            head.iter()
                .any(|(_, alias)| alias.starts_with(group.as_str())),
            "{group} starved: {head:?}"
        );
    }
    // Neither group finishes before the other has made real progress.
    let switches = world
        .batched
        .windows(2)
        .filter(|pair| pair[0].1.as_bytes()[0] != pair[1].1.as_bytes()[0])
        .count();
    assert!(switches >= world.batched.len() / 4, "{switches} switches");
}
