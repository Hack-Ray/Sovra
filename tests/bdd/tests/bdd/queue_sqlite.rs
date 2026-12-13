use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use cucumber::{given, then, when};
use rusqlite::Connection;
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Queue};
use sovra_queue_sqlite::SqliteQueue;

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
    connection
        .execute_batch(concat!(
            include_str!("../../../../crates/sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/002_entries.sql"),
        ))
        .unwrap();
    world.inspect = Some(Connection::open(uri).unwrap());
    let mut queue = SqliteQueue::from_connection(connection, quota).unwrap();
    for device in [A, B, C] {
        queue.add_member(GROUP, device).unwrap();
    }
    world.queue = Some(queue);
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

fn outcome(seq: u64, cold: &[DeviceId]) -> AppendOutcome {
    AppendOutcome {
        seq: Seq(seq),
        cold_recipients: cold.to_vec(),
    }
}
