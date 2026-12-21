use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier, Mutex,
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
            include_str!("../../sovra-server/migrations/queue/003_cold_handoff.sql"),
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
fn deactivation_releases_backlog_only_for_the_deactivated_device() {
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
fn a_repeated_backlog_release_stops_at_its_recorded_position() {
    let mut q = setup(Connection::open_in_memory().unwrap());
    assert_eq!(q.backlog(B), Ok(vec![]));
    q.append(packet(1, EnvelopeKind::Application)).unwrap();
    let recorded = Backlog {
        group: GROUP,
        upto: Seq(1),
        handshake: false,
    };
    assert_eq!(q.backlog(B), Ok(vec![recorded]));
    // The sender's own entries are not waiting for it.
    assert_eq!(q.backlog(A), Ok(vec![]));

    let later = packet(2, EnvelopeKind::Handshake);
    q.append(later.clone()).unwrap();
    for _ in 0..2 {
        q.release_backlog(GROUP, B, recorded.upto).unwrap();
        assert_eq!(q.pending(GROUP, B, 10).unwrap(), [(Seq(2), later.clone())]);
    }
    assert_eq!(q.pending(GROUP, C, 10).unwrap().len(), 2);
    assert_eq!(
        q.backlog(B),
        Ok(vec![Backlog {
            group: GROUP,
            upto: Seq(2),
            handshake: true
        }])
    );
    q.release_backlog(GROUP, B, Seq(2)).unwrap();
    q.release_backlog(GROUP, C, Seq(2)).unwrap();
    assert_eq!(payload_count(&q), 0);
    // The device is still a member.
    q.append(packet(3, EnvelopeKind::Application)).unwrap();
    assert_eq!(q.pending(GROUP, B, 10).unwrap().len(), 1);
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
fn concurrent_handshake_append_and_ack_leave_only_the_new_handshake_pending() {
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

#[derive(Clone)]
struct FakeClock(Arc<AtomicU64>);

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[test]
fn clock_rollback_before_ack_does_not_shorten_dedup_even_after_reopen() {
    let db = TestDatabase::new();
    let connection = Connection::open(db.path()).unwrap();
    migrate_queue(&connection);
    let clock = FakeClock(Arc::new(AtomicU64::new(100)));
    let mut q = SqliteQueue::with_clock(connection, 1, clock.clone()).unwrap();
    q.add_member(GROUP, A).unwrap();
    q.add_member(GROUP, B).unwrap();
    let value = packet(1, EnvelopeKind::Application);
    let day = DEDUP_RETENTION_SECONDS as u64;
    let before_rollback = 100 + day * 3;

    clock.0.store(before_rollback, Ordering::Relaxed);
    assert_eq!(q.append(value.clone()), Ok(outcome(1, &[])));
    clock.0.store(10, Ordering::Relaxed);
    q.ack(GROUP, B, Seq(1)).unwrap();
    clock.0.store(before_rollback + 1, Ordering::Relaxed);
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    drop(q);

    // The new process begins with an unrelated reading but continues the
    // persisted logical clock.
    clock.0.store(20, Ordering::Relaxed);
    let mut q =
        SqliteQueue::with_clock(Connection::open(db.path()).unwrap(), 1, clock.clone()).unwrap();
    clock.0.store(20 + day - 2, Ordering::Relaxed);
    assert_eq!(
        q.append(value.clone()),
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    clock.0.store(20 + day - 1, Ordering::Relaxed);
    assert_eq!(q.append(value), Ok(outcome(2, &[])));
}

#[derive(Clone, Default)]
struct ColdObjects(Arc<Mutex<HashMap<ColdKey, Vec<u8>>>>);

impl ColdStorage for ColdObjects {
    fn put_once(&self, key: ColdKey, bytes: &[u8]) -> Result<(), sovra_ports::server::PortError> {
        let mut objects = self.0.lock().unwrap();
        let stored = objects.entry(key).or_insert_with(|| bytes.to_vec());
        assert_eq!(stored, bytes);
        Ok(())
    }

    fn get(&self, key: ColdKey) -> Result<Vec<u8>, sovra_ports::server::PortError> {
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| sovra_ports::server::PortError("missing object".into()))
    }

    fn delete(&self, key: ColdKey) -> Result<(), sovra_ports::server::PortError> {
        self.0.lock().unwrap().remove(&key);
        Ok(())
    }
}

fn local_ciphertext(q: &SqliteQueue, seq: u64) -> Option<Vec<u8>> {
    q.connection
        .query_row(
            "SELECT ciphertext FROM queue_application WHERE seq = ?1",
            [seq],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn mixed_handoff_keeps_hot_bytes_until_ack_and_cold_delivery_survives_reopen() {
    let db = TestDatabase::new();
    let connection = Connection::open(db.path()).unwrap();
    migrate_queue(&connection);
    let storage = ColdObjects::default();
    let key = ColdKey {
        group: GROUP,
        seq: Seq(2),
    };
    let mut q = SqliteQueue::with_cold_storage(connection, 1, storage.clone()).unwrap();
    q.add_member(GROUP, A).unwrap();
    q.add_member(GROUP, B).unwrap();
    let first = packet(1, EnvelopeKind::Application);
    let second = packet(2, EnvelopeKind::Application);
    assert_eq!(q.append(first.clone()), Ok(outcome(1, &[])));
    q.add_member(GROUP, C).unwrap();
    assert_eq!(q.append(second.clone()), Ok(outcome(2, &[B])));
    assert_eq!(q.maintain_cold_storage(), Ok(true));
    assert_eq!(local_ciphertext(&q, 2), Some(second.ciphertext.clone()));
    assert_eq!(q.pending(GROUP, C, 10).unwrap(), [(Seq(2), second.clone())]);

    q.ack(GROUP, C, Seq(2)).unwrap();
    assert_eq!(local_ciphertext(&q, 2), None);
    drop(q);
    assert!(matches!(
        SqliteQueue::from_connection(Connection::open(db.path()).unwrap(), 1),
        Err(QueueError::Unavailable)
    ));

    let mut q =
        SqliteQueue::with_cold_storage(Connection::open(db.path()).unwrap(), 1, storage.clone())
            .unwrap();
    assert_eq!(
        q.pending(GROUP, B, 10).unwrap(),
        [(Seq(1), first), (Seq(2), second)]
    );
    let stored = storage.0.lock().unwrap().remove(&key).unwrap();
    assert_eq!(q.pending(GROUP, B, 10), Err(QueueError::Unavailable));
    storage.0.lock().unwrap().insert(key, stored);
    q.ack(GROUP, B, Seq(2)).unwrap();
    assert_eq!(q.maintain_cold_storage(), Ok(true));
    assert_eq!(q.maintain_cold_storage(), Ok(false));
    assert!(storage.get(key).is_err());
    assert_eq!(
        q.append(packet(3, EnvelopeKind::Application)),
        Ok(outcome(3, &[]))
    );
}

#[test]
fn completion_rollback_leaves_ciphertext_for_resume_or_ack_before_retry() {
    let db = TestDatabase::new();
    let connection = Connection::open(db.path()).unwrap();
    migrate_queue(&connection);
    let storage = ColdObjects::default();
    let mut q = SqliteQueue::with_cold_storage(connection, 0, storage.clone()).unwrap();
    for device in [A, B] {
        q.add_member(GROUP, device).unwrap();
    }
    let first = packet(1, EnvelopeKind::Application);
    let second = packet(2, EnvelopeKind::Application);
    let second_key = ColdKey {
        group: GROUP,
        seq: Seq(2),
    };
    q.append(first.clone()).unwrap();
    q.connection
        .execute_batch(
            "CREATE TRIGGER fail_confirm BEFORE UPDATE OF state ON queue_cold
         WHEN NEW.state = 'confirmed' BEGIN SELECT RAISE(ABORT, 'fault injection'); END;",
        )
        .unwrap();
    assert_eq!(q.maintain_cold_storage(), Err(QueueError::Unavailable));
    assert_eq!(q.pending(GROUP, B, 2).unwrap(), [(Seq(1), first)]);
    q.ack(GROUP, B, Seq(1)).unwrap();
    assert_eq!(q.maintain_cold_storage(), Ok(true));
    assert!(storage.0.lock().unwrap().is_empty());

    q.append(second.clone()).unwrap();
    assert_eq!(q.maintain_cold_storage(), Err(QueueError::Unavailable));
    assert_eq!(local_ciphertext(&q, 2), Some(second.ciphertext.clone()));
    assert_eq!(storage.0.lock().unwrap().len(), 1);
    q.connection
        .execute_batch("DROP TRIGGER fail_confirm")
        .unwrap();
    drop(q);

    let mut q =
        SqliteQueue::with_cold_storage(Connection::open(db.path()).unwrap(), 0, storage.clone())
            .unwrap();
    assert_eq!(q.maintain_cold_storage(), Ok(true));
    assert_eq!(local_ciphertext(&q, 2), None);
    assert_eq!(q.pending(GROUP, B, 2).unwrap(), [(Seq(2), second)]);
    assert_eq!(storage.0.lock().unwrap().len(), 1);
    assert!(storage.get(second_key).is_ok());
}

#[test]
fn v2_upgrade_backfills_existing_hot_quota_and_queues_existing_overflow() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(concat!(
            include_str!("../../sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../sovra-server/migrations/queue/002_entries.sql"),
        ))
        .unwrap();
    let group = GROUP.0.to_be_bytes();
    let sender = A.0.to_be_bytes();
    connection
        .execute("INSERT INTO queue_heads VALUES (?1, 2)", [group])
        .unwrap();
    for (device, cursor) in [(A, 0), (B, 0), (C, 1)] {
        connection
            .execute(
                "INSERT INTO queue_members VALUES (?1, ?2, ?3)",
                params![group, device.0.to_be_bytes(), cursor],
            )
            .unwrap();
    }
    for seq in [1, 2] {
        let value = packet(seq, EnvelopeKind::Application);
        connection
            .execute(
                "INSERT INTO queue_application VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    group,
                    seq as u64,
                    value.id.0.to_be_bytes(),
                    sender,
                    value.epoch.0.to_be_bytes(),
                    value.ciphertext
                ],
            )
            .unwrap();
    }
    connection
        .execute(
            "INSERT INTO queue_overflow VALUES (?1, ?2, 2)",
            params![group, B.0.to_be_bytes()],
        )
        .unwrap();
    connection
        .execute_batch(include_str!(
            "../../sovra-server/migrations/queue/003_cold_handoff.sql"
        ))
        .unwrap();

    let storage = ColdObjects::default();
    let mut q = SqliteQueue::with_cold_storage(connection, 1, storage.clone()).unwrap();
    assert_eq!(
        q.append(packet(3, EnvelopeKind::Application)),
        Ok(outcome(3, &[B, C]))
    );
    assert_eq!(q.maintain_cold_storage(), Ok(true));
    assert!(storage
        .get(ColdKey {
            group: GROUP,
            seq: Seq(2)
        })
        .is_ok());
    assert_eq!(local_ciphertext(&q, 2), Some(vec![42]));
    q.ack(GROUP, B, Seq(1)).unwrap();
    assert_eq!(
        q.append(packet(4, EnvelopeKind::Application)),
        Ok(outcome(4, &[C]))
    );
}
