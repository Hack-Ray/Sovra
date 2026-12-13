use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use cucumber::{given, then, when};
use rusqlite::Connection;
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, Queue};
use sovra_queue_sqlite::SqliteQueue;

const A: DeviceId = DeviceId(1);
const B: DeviceId = DeviceId(2);
const C: DeviceId = DeviceId(3);
const GROUP: GroupId = GroupId(1);

#[derive(cucumber::World, Default)]
pub struct QueueWorld {
    queue: Option<SqliteQueue>,
    inspect: Option<Connection>,
    result: Option<Result<Seq, AppendError>>,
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
    static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
    let uri = format!("file:sovra-queue-bdd-{id}?mode=memory&cache=shared");
    let connection = Connection::open(&uri).unwrap();
    connection
        .pragma_update(None, "application_id", 0x5356_5155)
        .unwrap();
    world.inspect = Some(Connection::open(uri).unwrap());
    let mut queue = SqliteQueue::from_connection(connection, 1).unwrap();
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
    assert_eq!(world.result, Some(Ok(Seq(second))));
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
        Some(Err(AppendError::Duplicate { seq: Seq(seq) }))
    );
}

#[then("回應收件裝置容量已滿")]
fn quota(world: &mut QueueWorld) {
    assert_eq!(
        world.result,
        Some(Err(AppendError::QuotaExceeded { device: B }))
    );
}
