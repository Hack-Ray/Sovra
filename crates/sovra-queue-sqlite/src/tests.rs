use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Barrier,
    },
    thread,
};

use super::*;

const GROUP: GroupId = GroupId(1);
const A: DeviceId = DeviceId(1);
const B: DeviceId = DeviceId(2);
const C: DeviceId = DeviceId(3);

fn migrate_queue(connection: &Connection) {
    connection
        .execute_batch(concat!(
            include_str!("../../sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../sovra-server/migrations/queue/002_entries.sql"),
        ))
        .unwrap();
}

fn setup(connection: Connection) -> SqliteQueue {
    migrate_queue(&connection);
    let mut queue = SqliteQueue::from_connection(connection, 100).unwrap();
    for device in [A, B, C] {
        queue.add_member(GROUP, device).unwrap();
    }
    queue
}

fn packet(id: u128, kind: EnvelopeKind) -> Envelope {
    Envelope {
        group: GROUP,
        id: MessageId(id),
        sender: A,
        epoch: Epoch(0),
        kind,
        ciphertext: vec![42],
    }
}

fn payload_count(q: &SqliteQueue) -> i64 {
    q.connection.query_row(
        "SELECT (SELECT COUNT(*) FROM queue_application) + (SELECT COUNT(*) FROM queue_handshake)",
        [],
        |row| row.get(0),
    ).unwrap()
}

#[test]
fn deactivation_discard_is_atomic_and_preserves_other_recipients() {
    let mut q = setup(Connection::open_in_memory().unwrap());
    let value = packet(1, EnvelopeKind::Handshake);
    q.append(value.clone()).unwrap();
    q.ack(GROUP, B, Seq(1)).unwrap();
    assert_eq!(payload_count(&q), 1);
    q.deactivate(B).unwrap();
    assert_eq!(q.pending(GROUP, C, 10).unwrap(), [(Seq(1), value)]);
    assert_eq!(payload_count(&q), 1);
    q.deactivate(C).unwrap();
    assert_eq!(payload_count(&q), 0);
    assert_eq!(q.add_member(GROUP, C), Err(QueueError::DeviceDeactivated));
}

#[test]
fn append_failure_rolls_back_head_and_message_id() {
    let mut q = setup(Connection::open_in_memory().unwrap());
    q.connection
        .execute_batch(
            "CREATE TRIGGER fail_append BEFORE INSERT ON queue_handshake
         BEGIN SELECT RAISE(ABORT, 'fault injection'); END;",
        )
        .unwrap();
    let value = packet(1, EnvelopeKind::Handshake);
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Storage(QueueError::Unavailable))
    );
    assert_eq!(payload_count(&q), 0);
    q.connection
        .execute_batch("DROP TRIGGER fail_append")
        .unwrap();
    assert_eq!(q.append(value.clone()), Ok(outcome(1, &[])));
    assert_eq!(q.pending(GROUP, B, 5).unwrap(), [(Seq(1), value)]);
}

#[test]
fn pruning_failure_keeps_both_the_cursor_and_the_payload() {
    let mut q = setup(Connection::open_in_memory().unwrap());
    let value = packet(1, EnvelopeKind::Application);
    q.append(value.clone()).unwrap();
    q.ack(GROUP, B, Seq(1)).unwrap();
    q.connection
        .execute_batch(
            "CREATE TRIGGER fail_prune BEFORE DELETE ON queue_application
         BEGIN SELECT RAISE(ABORT, 'fault injection'); END;",
        )
        .unwrap();
    assert_eq!(q.ack(GROUP, C, Seq(1)), Err(QueueError::Unavailable));
    assert_eq!(q.deactivate(C), Err(QueueError::Unavailable));
    assert_eq!(q.pending(GROUP, C, 5).unwrap(), [(Seq(1), value)]);
    assert_eq!(payload_count(&q), 1);
    q.connection
        .execute_batch("DROP TRIGGER fail_prune")
        .unwrap();
    q.ack(GROUP, C, Seq(1)).unwrap();
    assert_eq!(payload_count(&q), 0);
}

#[test]
fn metadata_database_is_rejected() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "application_id", 0x5356_4D44)
        .unwrap();
    assert!(matches!(
        SqliteQueue::from_connection(connection, 1),
        Err(QueueError::InvalidDatabaseRole)
    ));
}

struct TestDatabase(PathBuf);

impl TestDatabase {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("sovra-queue-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn path(&self) -> PathBuf {
        self.0.join("queue.sqlite3")
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reopen(path: &Path) -> SqliteQueue {
    SqliteQueue::from_connection(Connection::open(path).unwrap(), 100).unwrap()
}

#[test]
fn disk_reopen_preserves_dedup_after_payload_removal() {
    let db = TestDatabase::new();
    let value = packet(1, EnvelopeKind::Application);
    {
        let mut q = setup(Connection::open(db.path()).unwrap());
        q.append(value.clone()).unwrap();
        q.ack(GROUP, B, Seq(1)).unwrap();
        q.ack(GROUP, C, Seq(1)).unwrap();
        assert_eq!(payload_count(&q), 0);
    }
    let mut q = reopen(&db.path());
    assert_eq!(
        q.append(value),
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    assert_eq!(
        q.append(packet(2, EnvelopeKind::Application)),
        Ok(outcome(2, &[]))
    );
}

#[test]
fn concurrent_append_and_ack_on_separate_connections_keep_pending_payload() {
    let db = TestDatabase::new();
    let connection = Connection::open(db.path()).unwrap();
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    let mut q = setup(connection);
    let initial = packet(1, EnvelopeKind::Application);
    let next = packet(2, EnvelopeKind::Handshake);
    q.append(initial.clone()).unwrap();
    q.ack(GROUP, C, Seq(1)).unwrap();
    let mut appender = reopen(&db.path());
    let mut acker = reopen(&db.path());
    let start = Barrier::new(2);
    thread::scope(|scope| {
        let append = scope.spawn(|| {
            start.wait();
            appender.append(next.clone())
        });
        let ack = scope.spawn(|| {
            start.wait();
            acker.ack(GROUP, B, Seq(1))
        });
        assert_eq!(append.join().unwrap(), Ok(outcome(2, &[])));
        assert_eq!(ack.join().unwrap(), Ok(()));
    });
    for device in [B, C] {
        assert_eq!(
            q.pending(GROUP, device, 10).unwrap(),
            [(Seq(2), next.clone())]
        );
    }
    assert_eq!(payload_count(&q), 1);
}

#[test]
fn conflicting_kind_and_epoch_are_never_retries() {
    let mut queue = setup(Connection::open_in_memory().unwrap());
    let baseline = packet(1, EnvelopeKind::Application);
    assert!(queue.append(baseline.clone()).is_ok());
    assert_eq!(
        queue.append(Envelope {
            kind: EnvelopeKind::Handshake,
            ..baseline.clone()
        }),
        Err(AppendError::MessageIdConflict)
    );
    assert_eq!(
        queue.append(Envelope {
            epoch: Epoch(99),
            ..baseline
        }),
        Err(AppendError::MessageIdConflict)
    );
}

fn outcome(seq: u64, cold: &[DeviceId]) -> AppendOutcome {
    AppendOutcome {
        seq: Seq(seq),
        cold_recipients: cold.to_vec(),
    }
}

#[test]
fn dedup_expiry_starts_only_when_no_recipient_is_waiting() {
    use std::sync::Arc;

    #[derive(Clone)]
    struct FakeClock(Arc<AtomicU64>);
    impl Clock for FakeClock {
        fn now_unix(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    let clock = FakeClock(Arc::new(AtomicU64::new(100)));
    let connection = Connection::open_in_memory().unwrap();
    migrate_queue(&connection);
    let mut q = SqliteQueue::with_clock(connection, 1, clock.clone()).unwrap();
    for device in [A, B, C] {
        q.add_member(GROUP, device).unwrap();
    }
    let value = packet(1, EnvelopeKind::Application);
    q.append(value.clone()).unwrap();
    let day = DEDUP_RETENTION_SECONDS as u64;
    let delivered_at = 100 + day * 2;
    clock.0.store(delivered_at, Ordering::Relaxed);
    q.expire_dedup().unwrap();
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    q.ack(GROUP, B, Seq(1)).unwrap();
    q.ack(GROUP, C, Seq(1)).unwrap();
    assert_eq!(payload_count(&q), 0);
    clock.0.store(delivered_at + day - 1, Ordering::Relaxed);
    q.expire_dedup().unwrap();
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    clock.0.store(delivered_at + day, Ordering::Relaxed);
    q.expire_dedup().unwrap();
    assert_eq!(q.append(value), Ok(outcome(2, &[])));
}

#[test]
fn failed_append_cancels_cold_route_and_valid_retry_survives_restart() {
    let db = TestDatabase::new();
    let connection = Connection::open(db.path()).unwrap();
    migrate_queue(&connection);
    let mut q = SqliteQueue::from_connection(connection, 1).unwrap();
    for device in [A, B, C] {
        q.add_member(GROUP, device).unwrap();
    }
    q.append(packet(1, EnvelopeKind::Application)).unwrap();
    q.ack(GROUP, B, Seq(1)).unwrap();
    q.connection
        .execute_batch(
            "CREATE TRIGGER fail_overflow BEFORE INSERT ON queue_application
         BEGIN SELECT RAISE(ABORT, 'fault injection'); END;",
        )
        .unwrap();
    let value = packet(2, EnvelopeKind::Application);
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Storage(QueueError::Unavailable))
    );
    let count: i64 = q
        .connection
        .query_row("SELECT COUNT(*) FROM queue_overflow", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    q.connection
        .execute_batch("DROP TRIGGER fail_overflow")
        .unwrap();
    assert_eq!(q.append(value.clone()), Ok(outcome(2, &[C])));
    drop(q);
    let mut q = reopen(&db.path());
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Duplicate {
            outcome: outcome(2, &[C])
        })
    );
    assert_eq!(q.pending(GROUP, B, 5).unwrap(), [(Seq(2), value.clone())]);
    assert_eq!(q.pending(GROUP, C, 5).unwrap()[1], (Seq(2), value));
}
