use cucumber::{given, then, when};
use ed25519_dalek::{Signer as _, SigningKey};
use sovra_directory::{
    AccountId, Approval, Device, DeviceEvent, Directory, DirectoryError, Enrollment,
    FallbackRotation, KeyPackage, LogPosition, PackageKind, PersonaId, Requester, Revocation,
    VerifiedDeviceLog,
};
use sovra_directory_sqlite::SqliteDirectory;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer as _,
};
use sovra_sequencer_sqlite::{provision_registered_leaf, SqliteSequencer};
use sovra_server::registry::open_directory;

use crate::sequencer::ScenarioWorld;

const FIRST: AccountId = AccountId(0x0123456789abcdefabcd);
const SECOND: AccountId = AccountId(0x23456789abcdefabcdef);
const ROOT: u8 = 1;
const OTHER: u8 = 2;
const NEW: u8 = 3;

#[derive(Debug, Default)]
pub(crate) struct Fixture {
    directory: Directory,
    personas: Option<(PersonaId, PersonaId)>,
    last: Option<Result<(), DirectoryError>>,
    retrieved: Vec<Option<KeyPackage>>,
    rotated: Option<KeyPackage>,
    persistent: Option<(tempfile::TempDir, PersonaId)>,
}

impl Fixture {
    fn first(&self) -> PersonaId {
        self.personas.unwrap().0
    }

    fn second(&self) -> PersonaId {
        self.personas.unwrap().1
    }

    fn requester(&self) -> Requester {
        Requester {
            account: FIRST,
            persona: self.first(),
        }
    }

    fn add(&mut self, device_key: u8) {
        let persona = self.first();
        let position = self.position();
        self.directory
            .enroll_device(
                FIRST,
                persona,
                enrollment(persona, position, device_key, ROOT, id(device_key)),
            )
            .unwrap();
    }

    fn position(&self) -> LogPosition {
        self.directory
            .next_log_position(FIRST, self.first())
            .unwrap()
    }
}

fn id(value: u8) -> DeviceId {
    DeviceId(u128::from(value))
}

fn key(value: u8) -> SigningKey {
    SigningKey::from_bytes(&[value; 32])
}

fn device(value: u8) -> Device {
    Device {
        id: id(value),
        signing_key: key(value).verifying_key().to_bytes(),
    }
}

fn enrollment(
    persona: PersonaId,
    position: LogPosition,
    value: u8,
    signer: u8,
    candidate: DeviceId,
) -> Enrollment {
    let device = Device {
        id: candidate,
        ..device(value)
    };
    let approver = id(signer);
    Enrollment {
        device,
        approval: Some(Approval {
            approver_device_id: approver,
            approval_sig: key(signer)
                .sign(&device.approval_message_v2(persona, position, approver))
                .to_bytes(),
        }),
        possession_sig: key(value)
            .sign(&device.possession_message(persona, position.seq))
            .to_bytes(),
        log_seq: position.seq,
    }
}

fn package(persona: PersonaId, kind: PackageKind, signer: u8) -> KeyPackage {
    let (package_id, bytes) = match kind {
        PackageKind::OneTime => (1, vec![1, 2, 3]),
        PackageKind::LastResort => (2, vec![3, 2, 1]),
    };
    let mut package = KeyPackage {
        id: package_id,
        kind,
        bytes,
        signature: [0; 64],
    };
    package.signature = key(signer)
        .sign(&package.signing_message(persona, id(ROOT)))
        .to_bytes();
    package
}

#[given("SQLite 目錄已有經簽章核准的裝置與單次套件")]
fn durable_device(world: &mut ScenarioWorld) {
    let dir = tempfile::tempdir().unwrap();
    let connection = rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap();
    connection
        .execute_batch("PRAGMA application_id = 0x53564D44; PRAGMA user_version = 8;")
        .unwrap();
    connection
        .execute_batch(sovra_directory_sqlite::SCHEMA)
        .unwrap();
    connection
        .execute_batch(sovra_directory_sqlite::ACTIVITY_SCHEMA)
        .unwrap();
    let mut directory = SqliteDirectory::new(connection).unwrap();
    let bootstrap = directory.prepare_persona(FIRST).unwrap();
    let persona = bootstrap.persona();
    let root = device(ROOT);
    directory
        .register_first_device(
            FIRST,
            bootstrap,
            root,
            key(ROOT)
                .sign(&root.possession_message(persona, 1))
                .to_bytes(),
        )
        .unwrap();
    directory
        .enroll_device(
            FIRST,
            persona,
            enrollment(
                persona,
                directory.next_log_position(FIRST, persona).unwrap(),
                OTHER,
                ROOT,
                id(OTHER),
            ),
        )
        .unwrap();
    directory
        .upload_key_package(
            FIRST,
            persona,
            root.id,
            package(persona, PackageKind::OneTime, ROOT),
        )
        .unwrap();
    world.directory.persistent = Some((dir, persona));
}

#[when("取用單次套件後重新開啟 SQLite 目錄")]
fn consume_durable_package(world: &mut ScenarioWorld) {
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    let mut directory = reopen_directory(dir);
    let requester = Requester {
        account: FIRST,
        persona: *persona,
    };
    assert_eq!(
        directory
            .take_key_package(requester, *persona, id(ROOT))
            .unwrap(),
        Some(package(*persona, PackageKind::OneTime, ROOT))
    );
}

#[then("仍可驗證原有裝置紀錄且該套件不可重新提供")]
fn confirm_durable_directory(world: &mut ScenarioWorld) {
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    let mut directory = reopen_directory(dir);
    let mut verified = VerifiedDeviceLog::new(*persona, device(ROOT));
    verified
        .update(&directory.device_log(*persona).unwrap())
        .unwrap();
    assert_eq!(verified.active_device(id(OTHER)), Some(device(OTHER)));
    let requester = Requester {
        account: FIRST,
        persona: *persona,
    };
    assert!(directory
        .take_key_package(requester, *persona, id(ROOT))
        .unwrap()
        .is_none());
    assert_eq!(
        directory.upload_key_package(
            FIRST,
            *persona,
            id(ROOT),
            package(*persona, PackageKind::OneTime, ROOT)
        ),
        Err(DirectoryError)
    );
}

fn reopen_directory(dir: &tempfile::TempDir) -> SqliteDirectory {
    SqliteDirectory::new(rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap())
        .unwrap()
}

#[given("兩個角色各有一台已登錄且持有簽章金鑰的裝置")]
fn registered_devices(world: &mut ScenarioWorld) {
    let directory = &mut world.directory.directory;
    let mut register = |owner, value| {
        let bootstrap = directory.prepare_persona(owner).unwrap();
        let persona = bootstrap.persona();
        let device = device(value);
        let proof = key(value)
            .sign(&device.possession_message(persona, 1))
            .to_bytes();
        directory
            .register_first_device(owner, bootstrap, device, proof)
            .unwrap();
        persona
    };
    world.directory.personas = Some((register(FIRST, ROOT), register(SECOND, OTHER)));
}

#[when("既有裝置為同角色的新裝置簽署核准")]
fn approve(world: &mut ScenarioWorld) {
    world.directory.add(NEW);
}

#[then("目錄接受該裝置的原始公鑰")]
fn accepted(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_eq!(
        fixture.directory.device(fixture.first(), id(NEW)),
        Some(device(NEW))
    );
}

#[when("新裝置核准簽章遭修改或來自其他角色")]
fn invalid_approval(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let position = fixture.position();
    let valid = enrollment(persona, position, NEW, ROOT, id(NEW));
    let mut modified = valid;
    modified.approval.as_mut().unwrap().approval_sig[0] ^= 1;
    let mut wrong_purpose = valid;
    wrong_purpose.possession_sig = key(NEW)
        .sign(
            &valid
                .device
                .approval_message_v2(persona, position, id(ROOT)),
        )
        .to_bytes();
    let no_proof = Enrollment {
        possession_sig: [0; 64],
        ..valid
    };
    let same_key = enrollment(persona, position, ROOT, ROOT, id(NEW));
    let other_signer = enrollment(persona, position, NEW, OTHER, id(NEW));
    for record in [modified, wrong_purpose, no_proof, same_key, other_signer] {
        assert_eq!(
            fixture.directory.enroll_device(FIRST, persona, record),
            Err(DirectoryError)
        );
    }
    assert_eq!(
        fixture.directory.enroll_device(SECOND, persona, valid),
        Err(DirectoryError)
    );
}

#[then("目錄拒絕登錄新裝置")]
fn rejected(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_eq!(fixture.directory.device(fixture.first(), id(NEW)), None);
}

#[when("既有裝置核准使用其他角色裝置識別的新裝置")]
fn duplicate_id(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let position = fixture.position();
    fixture.last = Some(fixture.directory.enroll_device(
        FIRST,
        persona,
        enrollment(persona, position, NEW, ROOT, id(OTHER)),
    ));
}

#[then("目錄拒絕重複的裝置識別且保留原裝置")]
fn reject_duplicate_id(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_eq!(fixture.last, Some(Err(DirectoryError)));
    assert_eq!(fixture.directory.device(fixture.first(), id(OTHER)), None);
    assert_eq!(
        fixture.directory.device(fixture.second(), id(OTHER)),
        Some(device(OTHER))
    );
}

#[when("已登錄裝置上傳帶有簽章的 KeyPackage")]
fn upload(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    fixture
        .directory
        .upload_key_package(
            FIRST,
            persona,
            id(ROOT),
            package(persona, PackageKind::OneTime, ROOT),
        )
        .unwrap();
}

#[then("目錄拒絕以原簽章替換內容")]
fn reject_substitution(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let mut modified = package(persona, PackageKind::OneTime, ROOT);
    modified.bytes[0] ^= 1;
    let changed_purpose = KeyPackage {
        kind: PackageKind::LastResort,
        ..package(persona, PackageKind::OneTime, ROOT)
    };
    for forged in [modified, changed_purpose] {
        assert_eq!(
            fixture
                .directory
                .upload_key_package(FIRST, persona, id(ROOT), forged),
            Err(DirectoryError)
        );
    }
}

#[then("取用後再次上傳同一個 KeyPackage 不會補回庫存")]
fn consume_once(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let requester = fixture.requester();
    let original = package(persona, PackageKind::OneTime, ROOT);
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, persona, id(ROOT)),
        Ok(Some(original.clone()))
    );
    assert_eq!(
        fixture
            .directory
            .upload_key_package(FIRST, persona, id(ROOT), original),
        Err(DirectoryError)
    );
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, persona, id(ROOT)),
        Ok(None)
    );
}

#[when("輸入包含核准和撤銷的角色裝置紀錄")]
fn revoke(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    fixture.add(NEW);
    let persona = fixture.first();
    let position = fixture.position();
    let mut record = Revocation {
        device: id(NEW),
        revoker: id(ROOT),
        signature: [0; 64],
        log_seq: position.seq,
    };
    record.signature = key(ROOT)
        .sign(&record.signing_message_v2(persona, position.previous_hash))
        .to_bytes();
    fixture
        .directory
        .revoke_device(FIRST, persona, record)
        .unwrap();
}

#[then("已驗證的根裝置能建立信任鏈")]
fn verify_chain(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    let persona = fixture.first();
    let events = fixture.directory.device_log(persona).unwrap();
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    verifier.update(&events[..2]).unwrap();
    assert_eq!(verifier.active_device(id(NEW)), Some(device(NEW)));
    let mut signed = package(persona, PackageKind::OneTime, NEW);
    signed.signature = key(NEW)
        .sign(&signed.signing_message(persona, id(NEW)))
        .to_bytes();
    verifier.verify_key_package(id(NEW), &signed).unwrap();
    verifier.update(events).unwrap();
    assert_eq!(verifier.active_device(id(NEW)), None);
    assert_eq!(
        verifier.verify_key_package(id(NEW), &signed),
        Err(DirectoryError)
    );
    assert!(matches!(events[2], DeviceEvent::RevokedV2(_)));
}

#[when("第三台有效裝置簽署另一台裝置的撤銷")]
fn peer_revocation(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    fixture.add(NEW);
    fixture.add(4);
    let persona = fixture.first();
    let position = fixture.position();
    let mut record = Revocation {
        device: id(NEW),
        revoker: id(4),
        signature: [0; 64],
        log_seq: position.seq,
    };
    record.signature = key(4)
        .sign(&record.signing_message_v2(persona, position.previous_hash))
        .to_bytes();
    fixture.last = Some(fixture.directory.revoke_device(FIRST, persona, record));
}

#[then("目錄與客戶端都接受撤銷")]
fn peer_revocation_is_accepted(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    let persona = fixture.first();
    assert_eq!(fixture.last, Some(Ok(())));
    assert_eq!(fixture.directory.device(persona, id(NEW)), None);
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    verifier
        .update(fixture.directory.device_log(persona).unwrap())
        .unwrap();
    assert_eq!(verifier.active_device(id(NEW)), None);
    assert_eq!(verifier.active_device(id(4)), Some(device(4)));
}

#[then("客戶端拒絕被修改或回退的紀錄")]
fn reject_modified_log(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    let persona = fixture.first();
    let events = fixture.directory.device_log(persona).unwrap();
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    verifier.update(events).unwrap();
    assert_eq!(verifier.update(&events[..2]), Err(DirectoryError));
    assert_eq!(verifier.active_device(id(NEW)), None);
    let mut first_check = VerifiedDeviceLog::new(persona, device(ROOT));
    let mut forged = events.to_vec();
    let DeviceEvent::EnrolledV2(ref mut record) = forged[1] else {
        panic!("expected enrollment")
    };
    record.approval.as_mut().unwrap().approval_sig[0] ^= 1;
    assert_eq!(first_check.update(&forged), Err(DirectoryError));
    assert_eq!(
        first_check.update(&[events[0], events[2]]),
        Err(DirectoryError)
    );
    assert_eq!(
        VerifiedDeviceLog::new(persona, device(OTHER)).update(events),
        Err(DirectoryError)
    );
}

#[then("撤銷的裝置不能再核准且識別不可重用")]
fn reject_revoked_approver(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let position = fixture.position();
    for record in [
        enrollment(persona, position, 4, NEW, id(4)),
        enrollment(persona, position, 4, ROOT, id(NEW)),
    ] {
        assert_eq!(
            fixture.directory.enroll_device(FIRST, persona, record),
            Err(DirectoryError)
        );
    }
    assert_eq!(fixture.directory.device_log(persona).unwrap().len(), 3);
}

#[then("客戶端拒絕由已撤銷裝置簽署的下一筆核准")]
fn client_rejects_revoked_approver(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    let persona = fixture.first();
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    let mut history = fixture.directory.device_log(persona).unwrap().to_vec();
    verifier.update(&history).unwrap();
    let position = verifier.next_log_position().unwrap();
    assert_eq!(position, fixture.position());
    history.push(DeviceEvent::EnrolledV2(enrollment(
        persona,
        position,
        4,
        NEW,
        id(4),
    )));
    assert_eq!(verifier.update(&history), Err(DirectoryError));
    assert_eq!(verifier.active_device(id(4)), None);
    *history.last_mut().unwrap() =
        DeviceEvent::EnrolledV2(enrollment(persona, position, 4, ROOT, id(4)));
    verifier.update(&history).unwrap();
    assert_eq!(verifier.active_device(id(4)), Some(device(4)));
}

#[when("既有裝置根據不同的紀錄雜湊簽署核准")]
fn approval_of_wrong_prefix(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let mut position = fixture.position();
    position.previous_hash[0] ^= 1;
    let approval = enrollment(persona, position, NEW, ROOT, id(NEW));
    assert_eq!(
        fixture.directory.enroll_device(FIRST, persona, approval),
        Err(DirectoryError)
    );
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    let mut history = fixture.directory.device_log(persona).unwrap().to_vec();
    verifier.update(&history).unwrap();
    history.push(DeviceEvent::EnrolledV2(approval));
    assert_eq!(verifier.update(&history), Err(DirectoryError));
}

#[when("將核准證據改用於其他角色或過期序號")]
fn replay(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let first = fixture.first();
    let second = fixture.second();
    let approval = enrollment(first, fixture.position(), NEW, ROOT, id(NEW));
    assert_eq!(
        fixture.directory.enroll_device(SECOND, second, approval),
        Err(DirectoryError)
    );
    fixture.add(4);
    assert_eq!(
        fixture.directory.enroll_device(FIRST, first, approval),
        Err(DirectoryError)
    );
}

#[then("目錄拒絕核准且不會新增紀錄")]
fn check_replay(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_eq!(
        fixture.directory.device_log(fixture.first()).unwrap().len(),
        2
    );
    assert_eq!(
        fixture
            .directory
            .device_log(fixture.second())
            .unwrap()
            .len(),
        1
    );
    assert_eq!(fixture.directory.device(fixture.first(), id(NEW)), None);
}

#[when("其他帳號或同角色的其他裝置冒用目標裝置")]
fn unauthorized(world: &mut ScenarioWorld) {
    world.directory.add(NEW);
}

#[then("目錄拒絕上傳和不相符角色的取用")]
fn reject_unauthorized_actions(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let first = fixture.first();
    let second = fixture.second();
    let valid = package(first, PackageKind::OneTime, ROOT);
    let wrong_signer = package(first, PackageKind::OneTime, NEW);
    assert_eq!(
        fixture
            .directory
            .upload_key_package(FIRST, first, id(ROOT), wrong_signer),
        Err(DirectoryError)
    );
    assert_eq!(
        fixture
            .directory
            .upload_key_package(SECOND, first, id(ROOT), valid.clone()),
        Err(DirectoryError)
    );
    fixture
        .directory
        .upload_key_package(FIRST, first, id(ROOT), valid.clone())
        .unwrap();

    assert_eq!(
        fixture.directory.take_key_package(
            Requester {
                account: SECOND,
                persona: first
            },
            first,
            id(ROOT)
        ),
        Err(DirectoryError)
    );
    let requester = Requester {
        account: SECOND,
        persona: second,
    };
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, second, id(ROOT)),
        Err(DirectoryError)
    );
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, first, id(ROOT)),
        Ok(Some(valid))
    );
}

#[given("裝置已上傳正常套件和保留套件")]
fn upload_fallback(world: &mut ScenarioWorld) {
    upload(world);
    let fixture = &mut world.directory;
    let persona = fixture.first();
    fixture
        .directory
        .upload_key_package(
            FIRST,
            persona,
            id(ROOT),
            package(persona, PackageKind::LastResort, ROOT),
        )
        .unwrap();
}

#[when("另一帳號的有效角色連續取用套件")]
fn retrieve_from_other_account(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let first = fixture.first();
    let requester = Requester {
        account: SECOND,
        persona: fixture.second(),
    };
    fixture.retrieved = (0..3)
        .map(|_| {
            fixture
                .directory
                .take_key_package(requester, first, id(ROOT))
                .unwrap()
        })
        .collect();
}

#[then("正常套件只出現一次且保留套件持續可用")]
fn check_fallback(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    let expected = [
        PackageKind::OneTime,
        PackageKind::LastResort,
        PackageKind::LastResort,
    ]
    .map(|kind| Some(package(fixture.first(), kind, ROOT)));
    assert_eq!(fixture.retrieved, expected);
}

#[when("裝置簽署輪替保留套件")]
fn rotate_fallback(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let position = fixture.position();
    let old = package(persona, PackageKind::LastResort, ROOT);
    let mut next = KeyPackage {
        id: 3,
        bytes: vec![9, 8, 7],
        ..old.clone()
    };
    next.signature = key(ROOT)
        .sign(&next.signing_message(persona, id(ROOT)))
        .to_bytes();
    let mut rotation = FallbackRotation {
        device: id(ROOT),
        old_id: old.id,
        new_id: next.id,
        new_package_hash: next.content_hash(),
        signature: [0; 64],
        log_seq: position.seq,
    };
    rotation.signature = key(ROOT)
        .sign(&rotation.signing_message(persona, position.previous_hash))
        .to_bytes();
    let mut different = next.clone();
    different.bytes = vec![7, 8, 9];
    different.signature = key(ROOT)
        .sign(&different.signing_message(persona, id(ROOT)))
        .to_bytes();
    assert_eq!(
        fixture
            .directory
            .rotate_fallback(FIRST, persona, rotation, different),
        Err(DirectoryError)
    );
    assert_eq!(fixture.position(), position);
    fixture
        .directory
        .rotate_fallback(FIRST, persona, rotation, next.clone())
        .unwrap();
    assert_eq!(
        fixture
            .directory
            .rotate_fallback(FIRST, persona, rotation, next.clone()),
        Err(DirectoryError)
    );
    assert_eq!(
        fixture
            .directory
            .upload_key_package(FIRST, persona, id(ROOT), old),
        Err(DirectoryError)
    );
    fixture.rotated = Some(next);
}

#[then("目錄回傳新保留套件且客戶端拒絕舊套件")]
fn validate_rotation(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let requester = fixture.requester();
    let old = package(persona, PackageKind::LastResort, ROOT);
    let next = fixture.rotated.as_ref().unwrap();
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, persona, id(ROOT)),
        Ok(Some(package(persona, PackageKind::OneTime, ROOT)))
    );
    assert_eq!(
        fixture
            .directory
            .take_key_package(requester, persona, id(ROOT)),
        Ok(Some(next.clone()))
    );
    let events = fixture.directory.device_log(persona).unwrap();
    assert!(matches!(
        events.last(),
        Some(DeviceEvent::FallbackRotated(_))
    ));
    let mut verifier = VerifiedDeviceLog::new(persona, device(ROOT));
    verifier.update(&events[..events.len() - 1]).unwrap();
    verifier.verify_key_package(id(ROOT), &old).unwrap();
    verifier.update(events).unwrap();
    verifier.verify_key_package(id(ROOT), next).unwrap();
    assert_eq!(
        verifier.verify_key_package(id(ROOT), &old),
        Err(DirectoryError)
    );

    let position = verifier.next_log_position().unwrap();
    let mut reuse = FallbackRotation {
        device: id(ROOT),
        old_id: next.id,
        new_id: old.id,
        new_package_hash: old.content_hash(),
        signature: [0; 64],
        log_seq: position.seq,
    };
    reuse.signature = key(ROOT)
        .sign(&reuse.signing_message(persona, position.previous_hash))
        .to_bytes();
    let mut history = events.to_vec();
    history.push(DeviceEvent::FallbackRotated(reuse));
    assert_eq!(verifier.update(&history), Err(DirectoryError));
    verifier.verify_key_package(id(ROOT), next).unwrap();
}

#[when("角色由伺服器配置並建立裝置清單")]
fn inspect_scope(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_ne!(fixture.first(), fixture.second());
    let token = fixture.directory.prepare_persona(FIRST).unwrap();
    assert_ne!(token.persona(), fixture.first());
}

#[then("公開證據和除錯輸出不含帳號對應")]
fn check_privacy(world: &mut ScenarioWorld) {
    let fixture = &world.directory;
    assert_eq!(format!("{:?}", fixture.directory), "Directory { .. }");
    let log = format!(
        "{:?}",
        fixture.directory.device_log(fixture.first()).unwrap()
    );
    assert!(!log.contains("AccountId"));
    assert!(!log.contains(&FIRST.0.to_string()));
    assert!(!log.contains(&SECOND.0.to_string()));
}

#[then("客戶端以已驗證的裝置公鑰接受原套件並拒絕被替換的套件")]
fn client_checks_key_package(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let persona = fixture.first();
    let requester = fixture.requester();
    let original = fixture
        .directory
        .take_key_package(requester, persona, id(ROOT))
        .unwrap()
        .unwrap();
    let mut trusted = VerifiedDeviceLog::new(persona, device(ROOT));
    assert_eq!(
        trusted.verify_key_package(id(ROOT), &original),
        Err(DirectoryError)
    );
    trusted
        .update(fixture.directory.device_log(persona).unwrap())
        .unwrap();
    trusted.verify_key_package(id(ROOT), &original).unwrap();
    assert_eq!(
        trusted.verify_key_package(id(OTHER), &original),
        Err(DirectoryError)
    );

    let mut substituted = original;
    substituted.bytes[0] ^= 1;
    assert_eq!(
        trusted.verify_key_package(id(ROOT), &substituted),
        Err(DirectoryError)
    );
}

pub(crate) fn server_metadata() -> (tempfile::TempDir, SqliteDirectory, PersonaId) {
    let dir = tempfile::tempdir().unwrap();
    let connection = rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap();
    connection
        .pragma_update(None, "application_id", 0x5356_4D44)
        .unwrap();
    connection
        .pragma_update(None, "user_version", sovra_server::METADATA_SCHEMA_VERSION)
        .unwrap();
    for schema in [
        sovra_sequencer_sqlite::SCHEMA,
        sovra_sequencer_sqlite::REGISTRY_SCHEMA,
        sovra_directory_sqlite::SCHEMA,
        sovra_server::registry::QUEUE_REVOCATIONS_SCHEMA,
        sovra_sequencer_sqlite::DEPARTING_SCHEMA,
        sovra_directory_sqlite::ACTIVITY_SCHEMA,
    ] {
        connection.execute_batch(schema).unwrap();
    }
    let mut directory = open_directory(connection).unwrap();
    let bootstrap = directory.prepare_persona(FIRST).unwrap();
    let persona = bootstrap.persona();
    let root = device(ROOT);
    let proof = key(ROOT)
        .sign(&root.possession_message(persona, 1))
        .to_bytes();
    directory
        .register_first_device(FIRST, bootstrap, root, proof)
        .unwrap();
    (dir, directory, persona)
}

pub(crate) fn approve_other(
    directory: &mut SqliteDirectory,
    persona: PersonaId,
) -> Result<(), DirectoryError> {
    let position = directory.next_log_position(FIRST, persona).unwrap();
    directory.enroll_device(
        FIRST,
        persona,
        enrollment(persona, position, OTHER, ROOT, id(OTHER)),
    )
}

fn server_sequencer(dir: &tempfile::TempDir) -> SqliteSequencer {
    let connection = rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap();
    SqliteSequencer::new(connection, MembershipLimits::default()).unwrap()
}

#[given("伺服器的裝置目錄有一台根裝置和一台已核准的裝置")]
fn approved_in_server_directory(world: &mut ScenarioWorld) {
    let (dir, mut directory, persona) = server_metadata();
    approve_other(&mut directory, persona).unwrap();
    world.directory.persistent = Some((dir, persona));
}

#[then("兩台裝置可以一起建立群組")]
fn create_shared_group(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(
        server_sequencer(dir).create_group(GroupId(1), id(ROOT), &[id(ROOT), id(OTHER)]),
        Ok(())
    );
}

#[when("撤銷已核准的裝置")]
fn revoke_approved(world: &mut ScenarioWorld) {
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    let mut directory =
        open_directory(rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap())
            .unwrap();
    revoke_other(&mut directory, *persona).unwrap();
}

pub(crate) fn revoke_other(
    directory: &mut SqliteDirectory,
    persona: PersonaId,
) -> Result<(), DirectoryError> {
    let position = directory.next_log_position(FIRST, persona)?;
    let mut record = Revocation {
        device: id(OTHER),
        revoker: id(ROOT),
        signature: [0; 64],
        log_seq: position.seq,
    };
    record.signature = key(ROOT)
        .sign(&record.signing_message_v2(persona, position.previous_hash))
        .to_bytes();
    directory.revoke_device(FIRST, persona, record)
}

#[then("新的群組無法再加入該裝置")]
fn revoked_cannot_join(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(
        server_sequencer(dir).create_group(GroupId(2), id(ROOT), &[id(ROOT), id(OTHER)]),
        Err(CommitError::UnregisteredLeaf)
    );
}

#[given("新裝置的識別在 leaf 登錄表已被占用")]
fn leaf_already_taken(world: &mut ScenarioWorld) {
    let (dir, _, persona) = server_metadata();
    let connection = rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap();
    provision_registered_leaf(
        &connection,
        Leaf {
            device: id(OTHER),
            kind: LeafKind::Executor,
        },
    )
    .unwrap();
    world.directory.persistent = Some((dir, persona));
}

#[when("根裝置核准該新裝置")]
fn approve_taken_id(world: &mut ScenarioWorld) {
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    let mut directory =
        open_directory(rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap())
            .unwrap();
    let result = approve_other(&mut directory, *persona);
    world.directory.last = Some(result);
}

#[then("目錄拒絕且裝置紀錄維持原狀")]
fn enrollment_rolled_back(world: &mut ScenarioWorld) {
    assert_eq!(world.directory.last, Some(Err(DirectoryError)));
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(reopen_directory(dir).device_log(*persona).unwrap().len(), 1);
}

fn key_update(dir: &tempfile::TempDir, seen: Epoch, sender: u8) -> Result<Epoch, CommitError> {
    server_sequencer(dir).accept_commit(GroupId(1), seen, id(sender), MembershipChange::default())
}

#[then("該裝置對既有群組送出的 commit 被拒絕且 epoch 不變")]
fn revoked_cannot_commit(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(
        key_update(dir, Epoch(0), OTHER),
        Err(CommitError::UnregisteredSender)
    );
    // A commit built at epoch 0 is still current, so nothing advanced.
    assert_eq!(key_update(dir, Epoch(0), ROOT), Ok(Epoch(1)));
}

#[then("根裝置可以送出移除該裝置的 commit")]
fn root_removes_revoked(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    let change = MembershipChange {
        add: &[],
        remove: &[id(OTHER)],
    };
    assert_eq!(
        server_sequencer(dir).accept_commit(GroupId(1), Epoch(0), id(ROOT), change),
        Ok(Epoch(1))
    );
    assert_eq!(
        key_update(dir, Epoch(1), OTHER),
        Err(CommitError::NotAMember)
    );
    assert_eq!(
        server_sequencer(dir).recipients(GroupId(1), id(ROOT)),
        Ok(vec![])
    );
}

#[given("第三台裝置也獲核准且三台裝置都在同一群組")]
fn create_group_with_third_device(world: &mut ScenarioWorld) {
    let (dir, persona) = world.directory.persistent.as_ref().unwrap();
    let mut directory =
        open_directory(rusqlite::Connection::open(dir.path().join("metadata.db")).unwrap())
            .unwrap();
    let position = directory.next_log_position(FIRST, *persona).unwrap();
    directory
        .enroll_device(
            FIRST,
            *persona,
            enrollment(*persona, position, NEW, ROOT, id(NEW)),
        )
        .unwrap();
    server_sequencer(dir)
        .create_group(GroupId(1), id(ROOT), &[id(ROOT), id(OTHER), id(NEW)])
        .unwrap();
}

#[then("撤銷的裝置不能寄送一般訊息")]
fn revoked_cannot_send_application_messages(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(
        server_sequencer(dir).recipients(GroupId(1), id(OTHER)),
        Err(CommitError::UnregisteredSender)
    );
}

#[then("有效成員的收件名單排除撤銷的裝置")]
fn recipient_list_keeps_active_members(world: &mut ScenarioWorld) {
    let (dir, _) = world.directory.persistent.as_ref().unwrap();
    assert_eq!(
        server_sequencer(dir).recipients(GroupId(1), id(ROOT)),
        Ok(vec![id(NEW)])
    );
}
