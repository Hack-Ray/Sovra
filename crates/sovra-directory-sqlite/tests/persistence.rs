use std::{
    path::{Path, PathBuf},
    sync::Barrier,
    thread,
};

use ed25519_dalek::{Signer as _, SigningKey};
use rusqlite::Connection;
use sovra_directory::{
    AccountId, Approval, Device, DirectoryError, Enrollment, FallbackRotation, KeyPackage,
    LeafError, LogPosition, PackageKind, PersonaId, Requester, Revocation, VerifiedDeviceLog,
};
use sovra_directory_sqlite::{DeviceHooks, SqliteDirectory, SCHEMA};
use sovra_protocol::DeviceId;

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
            .execute_batch("PRAGMA application_id = 0x53564D44; PRAGMA user_version = 4;")
            .unwrap();
        connection.execute_batch(SCHEMA).unwrap();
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
fn active_device_reports_owner_and_key_until_revocation() {
    let db = TestDb::new();
    let mut store = db.open();
    assert_eq!(
        store.active_device(device(ROOT).id),
        Ok(Some((OWNER, device(ROOT))))
    );
    assert_eq!(store.active_device(device(42).id), Ok(None));

    let position = store.next_log_position(OWNER, db.persona).unwrap();
    store
        .enroll_device(OWNER, db.persona, enrollment(db.persona, position, 2))
        .unwrap();
    // A second connection sees the committed enrollment.
    assert_eq!(
        db.open().active_device(device(2).id),
        Ok(Some((OWNER, device(2))))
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
    assert_eq!(db.open().active_device(device(2).id), Ok(None));
    assert_eq!(
        db.open().active_device(device(ROOT).id),
        Ok(Some((OWNER, device(ROOT))))
    );
}
