use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    },
    thread,
};

use ed25519_dalek::{Signer as _, SigningKey};
use rusqlite::Connection;
use sovra_directory::{
    activity::DAY_SECS, AccountId, Approval, Device, DirectoryError, Enrollment, FallbackRotation,
    KeyPackage, LeafError, LogPosition, PackageKind, PersonaId, Requester, Revocation,
    VerifiedDeviceLog,
};
use sovra_directory_sqlite::{
    ClearedBacklog, DeviceHooks, KnownDevice, SqliteDirectory, ACTIVITY_SCHEMA, SCHEMA,
};
use sovra_ports::Clock;
use sovra_protocol::{DeviceId, GroupId, Seq};

const OWNER: AccountId = AccountId(u128::MAX - 8);
const ROOT: u8 = 1;

struct TestDb {
    _dir: tempfile::TempDir,
    path: PathBuf,
    persona: PersonaId,
}

impl TestDb {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .unwrap();
        connection
            .execute_batch("PRAGMA application_id = 0x53564D44; PRAGMA user_version = 9;")
            .unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection.execute_batch(ACTIVITY_SCHEMA).unwrap();
        let mut store = SqliteDirectory::new(connection).unwrap();
        let persona = register(&mut store, OWNER, ROOT).unwrap();
        Self {
            _dir: dir,
            path,
            persona,
        }
    }

    fn open(&self) -> SqliteDirectory {
        open(&self.path)
    }

    fn requester(&self) -> Requester {
        Requester {
            account: OWNER,
            persona: self.persona,
        }
    }
}

fn open(path: &Path) -> SqliteDirectory {
    SqliteDirectory::new(Connection::open(path).unwrap()).unwrap()
}

fn key(slot: u8) -> SigningKey {
    SigningKey::from_bytes(&[slot; 32])
}

fn device(slot: u8) -> Device {
    Device {
        id: DeviceId(u128::MAX - u128::from(slot)),
        signing_key: key(slot).verifying_key().to_bytes(),
    }
}

fn register(
    store: &mut SqliteDirectory,
    owner: AccountId,
    slot: u8,
) -> Result<PersonaId, DirectoryError> {
    let bootstrap = store.prepare_persona(owner)?;
    let persona = bootstrap.persona();
    let root = device(slot);
    let proof = key(slot)
        .sign(&root.possession_message(persona, 1))
        .to_bytes();
    store.register_first_device(owner, bootstrap, root, proof)?;
    Ok(persona)
}

fn enrollment(persona: PersonaId, position: LogPosition, slot: u8) -> Enrollment {
    let candidate = device(slot);
    let approver = device(ROOT).id;
    Enrollment {
        device: candidate,
        approval: Some(Approval {
            approver_device_id: approver,
            approval_sig: key(ROOT)
                .sign(&candidate.approval_message_v2(persona, position, approver))
                .to_bytes(),
        }),
        possession_sig: key(slot)
            .sign(&candidate.possession_message(persona, position.seq))
            .to_bytes(),
        log_seq: position.seq,
    }
}

fn package(persona: PersonaId, id: u128, kind: PackageKind) -> KeyPackage {
    let mut package = KeyPackage {
        id,
        kind,
        bytes: id.to_be_bytes().to_vec(),
        signature: [0; 64],
    };
    package.signature = key(ROOT)
        .sign(&package.signing_message(persona, device(ROOT).id))
        .to_bytes();
    package
}

#[test]
fn only_lifetime_errors_are_skipped_and_skipped_packages_remain_reserved() {
    let db = TestDb::new();
    let root = device(ROOT).id;
    let first = package(db.persona, 1, PackageKind::OneTime);
    let second = package(db.persona, 2, PackageKind::OneTime);
    let mut store = db.open();
    store
        .upload_key_package(OWNER, db.persona, root, first.clone())
        .unwrap();

    let mut checking = db.open().with_hooks(DeviceHooks {
        validate_leaf: |_, pkg| match pkg.id {
            1 => Err(LeafError::OutsideLifetime),
            2 => Err(LeafError::Invalid),
            _ => Ok(()),
        },
        enrolled: |_, _| Ok(()),
        revoked: |_, _| Ok(()),
        deactivated: |_, _| Ok(()),
    });
    assert_eq!(
        checking.take_key_package(db.requester(), db.persona, root),
        Ok(None)
    );
    assert_eq!(
        store.upload_key_package(OWNER, db.persona, root, first.clone()),
        Err(DirectoryError)
    );

    store
        .upload_key_package(OWNER, db.persona, root, second.clone())
        .unwrap();
    store
        .upload_key_package(
            OWNER,
            db.persona,
            root,
            package(db.persona, 3, PackageKind::LastResort),
        )
        .unwrap();
    assert_eq!(
        checking.take_key_package(db.requester(), db.persona, root),
        Err(DirectoryError)
    );
    // Reopen with both packages valid. A temporary lifetime failure (e.g.
    // before not_before) and a later hard rejection must consume neither.
    let mut reopened = db.open();
    for expected in [first, second] {
        assert_eq!(
            reopened.take_key_package(db.requester(), db.persona, root),
            Ok(Some(expected))
        );
    }
}

#[test]
fn competing_connections_consume_a_one_time_key_package_once() {
    let db = TestDb::new();
    let device = device(ROOT).id;
    let package = package(db.persona, u128::MAX, PackageKind::OneTime);
    db.open()
        .upload_key_package(OWNER, db.persona, device, package.clone())
        .unwrap();

    let gate = Barrier::new(2);
    let outcomes = thread::scope(|scope| {
        let [first, second] = [db.open(), db.open()].map(|mut store| {
            let gate = &gate;
            let requester = db.requester();
            let persona = db.persona;
            scope.spawn(move || {
                gate.wait();
                store.take_key_package(requester, persona, device).unwrap()
            })
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(
        outcomes
            .iter()
            .filter_map(Option::as_ref)
            .collect::<Vec<_>>(),
        [&package]
    );
    assert_eq!(
        db.open()
            .upload_key_package(OWNER, db.persona, device, package),
        Err(DirectoryError)
    );
}

#[test]
fn persisted_approval_position_and_global_ids_survive_concurrent_enrollment() {
    let db = TestDb::new();
    let position = db.open().next_log_position(OWNER, db.persona).unwrap();
    let gate = Barrier::new(2);
    let outcomes = thread::scope(|scope| {
        let [first, second] = [2, 3].map(|slot| {
            let gate = &gate;
            let mut store = db.open();
            let persona = db.persona;
            scope.spawn(move || {
                let enrollment = enrollment(persona, position, slot);
                gate.wait();
                (slot, store.enroll_device(OWNER, persona, enrollment))
            })
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    let mut successes = outcomes.iter().filter(|(_, result)| result.is_ok());
    let winner = successes.next().unwrap().0;
    assert!(successes.next().is_none());

    let mut store = db.open();
    let mut verified = VerifiedDeviceLog::new(db.persona, device(ROOT));
    verified
        .update(&store.device_log(db.persona).unwrap())
        .unwrap();
    assert_eq!(
        verified.active_device(device(winner).id),
        Some(device(winner))
    );
    assert_eq!(
        register(&mut store, AccountId(9), winner),
        Err(DirectoryError)
    );

    let mut revocation = Revocation {
        device: device(winner).id,
        revoker: device(ROOT).id,
        signature: [0; 64],
        log_seq: 3,
    };
    let position = store.next_log_position(OWNER, db.persona).unwrap();
    revocation.signature = key(ROOT)
        .sign(&revocation.signing_message_v2(db.persona, position.previous_hash))
        .to_bytes();
    store.revoke_device(OWNER, db.persona, revocation).unwrap();
    drop(store);
    let mut store = db.open();
    verified
        .update(&store.device_log(db.persona).unwrap())
        .unwrap();
    assert!(verified.active_device(device(winner).id).is_none());
    assert_eq!(
        register(&mut store, AccountId(9), winner),
        Err(DirectoryError)
    );
}

#[test]
fn failed_fallback_insert_rolls_back_rotation_and_retirement() {
    let db = TestDb::new();
    let mut store = db.open();
    let root = device(ROOT).id;
    let before = package(db.persona, 1, PackageKind::LastResort);
    let after = package(db.persona, 2, PackageKind::LastResort);
    store
        .upload_key_package(OWNER, db.persona, root, before.clone())
        .unwrap();
    let position = store.next_log_position(OWNER, db.persona).unwrap();
    let mut rotation = FallbackRotation {
        device: root,
        old_id: before.id,
        new_id: after.id,
        new_package_hash: after.content_hash(),
        signature: [0; 64],
        log_seq: position.seq,
    };
    rotation.signature = key(ROOT)
        .sign(&rotation.signing_message(db.persona, position.previous_hash))
        .to_bytes();
    let probe = Connection::open(&db.path).unwrap();
    probe
        .execute_batch(
            "CREATE TRIGGER interrupt_rotation BEFORE INSERT ON directory_packages
         BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;",
        )
        .unwrap();
    assert_eq!(
        store.rotate_fallback(OWNER, db.persona, rotation, after.clone()),
        Err(DirectoryError)
    );
    drop(store);

    let mut store = db.open();
    assert_eq!(
        store.next_log_position(OWNER, db.persona).unwrap(),
        position
    );
    assert_eq!(
        store
            .take_key_package(db.requester(), db.persona, root)
            .unwrap(),
        Some(before)
    );
    probe
        .execute_batch("DROP TRIGGER interrupt_rotation;")
        .unwrap();
    store
        .rotate_fallback(OWNER, db.persona, rotation, after.clone())
        .unwrap();
    drop(store);
    assert_eq!(
        db.open()
            .take_key_package(db.requester(), db.persona, root)
            .unwrap(),
        Some(after)
    );
}

#[test]
fn invalid_account_cannot_consume_and_invalid_stored_evidence_is_rejected() {
    let db = TestDb::new();
    let root = device(ROOT).id;
    let package = package(db.persona, 7, PackageKind::OneTime);
    let mut store = db.open();
    store
        .upload_key_package(OWNER, db.persona, root, package.clone())
        .unwrap();
    let different = Requester {
        account: AccountId(19),
        persona: db.persona,
    };
    assert_eq!(
        store.take_key_package(different, db.persona, root),
        Err(DirectoryError)
    );
    assert_eq!(
        store
            .take_key_package(db.requester(), db.persona, root)
            .unwrap(),
        Some(package)
    );

    let connection = Connection::open(&db.path).unwrap();
    connection
        .execute(
            "UPDATE directory_events SET event = ?1",
            [&b"invalid evidence"[..]],
        )
        .unwrap();
    assert_eq!(store.device_log(db.persona), Err(DirectoryError));
}

#[test]
fn find_device_reports_owner_and_key_until_revocation() {
    let db = TestDb::new();
    let mut store = db.open();
    assert_eq!(
        store.find_device(device(ROOT).id),
        Ok(Some(KnownDevice::Active(OWNER, device(ROOT))))
    );
    assert_eq!(store.find_device(device(42).id), Ok(None));

    let position = store.next_log_position(OWNER, db.persona).unwrap();
    store
        .enroll_device(OWNER, db.persona, enrollment(db.persona, position, 2))
        .unwrap();
    // A second connection sees the committed enrollment.
    assert_eq!(
        db.open().find_device(device(2).id),
        Ok(Some(KnownDevice::Active(OWNER, device(2))))
    );

    let position = store.next_log_position(OWNER, db.persona).unwrap();
    let mut revocation = Revocation {
        device: device(2).id,
        revoker: device(ROOT).id,
        signature: [0; 64],
        log_seq: position.seq,
    };
    revocation.signature = key(ROOT)
        .sign(&revocation.signing_message_v2(db.persona, position.previous_hash))
        .to_bytes();
    store.revoke_device(OWNER, db.persona, revocation).unwrap();
    assert_eq!(db.open().find_device(device(2).id), Ok(None));
    assert_eq!(
        db.open().find_device(device(ROOT).id),
        Ok(Some(KnownDevice::Active(OWNER, device(ROOT))))
    );
}

// ---- Inactivity (ADR-0002) ----

#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Slots 1 (root) and 2 of one persona, both last seen at the start and past
/// the final reminder, so the next review a day later decides.
fn both_expiring() -> (TestDb, TestClock) {
    let db = TestDb::new();
    let clock = TestClock(Arc::new(AtomicU64::new(1_000_000)));
    let mut store = db.open().with_clock(clock.clone());
    let position = store.next_log_position(OWNER, db.persona).unwrap();
    store
        .enroll_device(OWNER, db.persona, enrollment(db.persona, position, 2))
        .unwrap();
    // The fixture registered the root with the system clock.
    Connection::open(&db.path)
        .unwrap()
        .execute("UPDATE device_activity SET last_seen_at = 1000000", [])
        .unwrap();
    clock.0.fetch_add(89 * DAY_SECS, Ordering::SeqCst);
    assert_eq!(store.review_activity().unwrap().reminded, 2);
    clock.0.fetch_add(DAY_SECS, Ordering::SeqCst);
    (db, clock)
}

fn active(store: &SqliteDirectory) -> Vec<u8> {
    [ROOT, 2]
        .into_iter()
        .filter(|slot| {
            matches!(
                store.find_device(device(*slot).id).unwrap(),
                Some(KnownDevice::Active(..))
            )
        })
        .collect()
}

#[test]
fn concurrent_reviews_of_two_expired_devices_leave_one_active() {
    for _ in 0..8 {
        let (db, clock) = both_expiring();
        let barrier = Barrier::new(4);
        let deactivated: usize = thread::scope(|scope| {
            let reviews: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let mut store = db.open().with_clock(clock.clone());
                        barrier.wait();
                        store.review_activity().unwrap().deactivated
                    })
                })
                .collect();
            reviews.into_iter().map(|run| run.join().unwrap()).sum()
        });
        assert_eq!(deactivated, 1);
        assert_eq!(active(&db.open()).len(), 1);
    }
}

#[test]
fn a_returning_device_and_a_review_agree_on_the_outcome() {
    for round in 0..40 {
        let (db, clock) = both_expiring();
        // The root is the survivor by a second, so slot 2 is the candidate.
        Connection::open(&db.path)
            .unwrap()
            .execute(
                "UPDATE device_activity SET last_seen_at = 1000001 WHERE device_id = ?1",
                [device(ROOT).id.0.to_be_bytes()],
            )
            .unwrap();
        clock.0.fetch_add(1, Ordering::SeqCst);
        let barrier = Barrier::new(2);
        let refused = thread::scope(|scope| {
            let review = scope.spawn(|| {
                let mut store = db.open().with_clock(clock.clone());
                barrier.wait();
                if round % 2 == 0 {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                store.review_activity().unwrap()
            });
            let mut store = db.open().with_clock(clock.clone());
            barrier.wait();
            if round % 2 == 1 {
                thread::sleep(std::time::Duration::from_millis(5));
            }
            let refused = store.seen(&[device(2).id]).unwrap();
            review.join().unwrap();
            refused
        });
        if refused.is_empty() {
            // The returned device stays, and the review may close the root.
            assert!(active(&db.open()).contains(&2));
        } else {
            assert_eq!(active(&db.open()), [ROOT]);
        }
    }
}

#[test]
fn a_device_that_returns_before_its_clear_is_recorded_loses_nothing() {
    let (db, clock) = both_expiring();
    let mut store = db.open().with_clock(clock);
    let review = store.review_activity().unwrap();
    assert_eq!((review.deactivated, review.clear.len()), (1, 1));
    let survivor = review.clear[0];
    let cleared = ClearedBacklog {
        group: GroupId(1),
        upto: Seq(9),
        rejoin: true,
    };
    assert_eq!(db.open().seen(&[survivor]), Ok(vec![]));
    assert_eq!(store.record_cleared(survivor, &[cleared]), Ok(false));
    assert_eq!(store.cleared_backlogs(survivor), Ok(vec![]));
}

#[test]
fn a_clear_is_reported_until_it_is_released_and_acknowledged() {
    let (db, clock) = both_expiring();
    let mut store = db.open().with_clock(clock);
    let survivor = store.review_activity().unwrap().clear[0];
    let entry = |upto, rejoin| ClearedBacklog {
        group: GroupId(1),
        upto: Seq(upto),
        rejoin,
    };
    assert_eq!(store.record_cleared(survivor, &[entry(5, true)]), Ok(true));
    // A later clear without commits keeps the need to rejoin.
    assert_eq!(store.record_cleared(survivor, &[entry(9, false)]), Ok(true));
    let latest = entry(9, true);
    assert_eq!(store.unreleased_backlogs(), Ok(vec![(survivor, latest)]));

    // Acknowledged before the queue acted: it stays recorded.
    store
        .acknowledge_cleared(survivor, GroupId(1), Seq(9))
        .unwrap();
    assert_eq!(store.cleared_backlogs(survivor), Ok(vec![latest]));
    // Confirming the superseded clear does not confirm the later one.
    store.confirm_released(survivor, entry(5, true)).unwrap();
    assert_eq!(store.unreleased_backlogs().unwrap().len(), 1);
    store.confirm_released(survivor, latest).unwrap();
    assert_eq!(store.unreleased_backlogs(), Ok(vec![]));
    store
        .acknowledge_cleared(survivor, GroupId(1), Seq(5))
        .unwrap();
    assert_eq!(store.cleared_backlogs(survivor), Ok(vec![latest]));
    store
        .acknowledge_cleared(survivor, GroupId(1), Seq(9))
        .unwrap();
    assert_eq!(store.cleared_backlogs(survivor), Ok(vec![]));
}

#[test]
fn an_interrupted_review_leaves_no_trace_and_the_retry_completes_it() {
    let (db, clock) = both_expiring();
    let mut failing = db.open().with_clock(clock.clone()).with_hooks(DeviceHooks {
        validate_leaf: |_, _| Ok(()),
        enrolled: |_, _| Ok(()),
        revoked: |_, _| Ok(()),
        deactivated: |_, _| Err(DirectoryError),
    });
    let review = failing.review_activity().unwrap();
    assert_eq!((review.deactivated, review.failed), (0, 1));
    assert_eq!(active(&failing).len(), 2);
    let mut store = db.open().with_clock(clock);
    assert_eq!(store.review_activity().unwrap().deactivated, 1);
    assert_eq!(store.review_activity().unwrap().deactivated, 0);
}

#[test]
fn signing_a_directory_change_counts_as_contact() {
    let (db, clock) = both_expiring();
    let mut store = db.open().with_clock(clock);
    let position = store.next_log_position(OWNER, db.persona).unwrap();
    store
        .enroll_device(OWNER, db.persona, enrollment(db.persona, position, 3))
        .unwrap();
    // The root approved a device a moment ago, so only slot 2 is away.
    assert_eq!(store.reminders(device(2).id), Ok(vec![]));
    let review = store.review_activity().unwrap();
    assert_eq!((review.deactivated, review.clear), (1, vec![]));
    assert_eq!(active(&store), [ROOT]);
}

#[test]
fn a_device_revoked_before_the_upgrade_is_not_the_surviving_device() {
    let (db, clock) = both_expiring();
    let mut store = db.open().with_clock(clock);
    let position = store.next_log_position(OWNER, db.persona).unwrap();
    let mut revocation = Revocation {
        device: device(2).id,
        revoker: device(ROOT).id,
        signature: [0; 64],
        log_seq: position.seq,
    };
    revocation.signature = key(ROOT)
        .sign(&revocation.signing_message_v2(db.persona, position.previous_hash))
        .to_bytes();
    store.revoke_device(OWNER, db.persona, revocation).unwrap();
    // As after the upgrade: the log knows about the revocation, this table
    // does not, and the revoked device was seen more recently.
    Connection::open(&db.path)
        .unwrap()
        .execute_batch(
            "UPDATE device_activity
             SET state = 'active', reminded_day = 89, reminded_at = 0, last_seen_at = 5;
             UPDATE device_activity SET last_seen_at = 1
             WHERE device_id = (SELECT min(device_id) FROM device_activity);",
        )
        .unwrap();
    let review = store.review_activity().unwrap();
    assert_eq!((review.deactivated, review.clear.len()), (0, 1));
    assert_eq!(review.clear, [device(ROOT).id]);
    assert_eq!(active(&store), [ROOT]);
}

#[test]
fn older_metadata_schemas_are_refused() {
    let db = TestDb::new();
    for version in [7, 8] {
        let connection = Connection::open(&db.path).unwrap();
        connection
            .pragma_update(None, "user_version", version)
            .unwrap();
        assert!(SqliteDirectory::new(connection).is_err());
    }
}
