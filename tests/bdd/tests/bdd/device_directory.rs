use cucumber::{given, then, when};
use ed25519_dalek::{Signer as _, SigningKey};
use sovra_directory::{
    AccountId, Approval, Device, DeviceEvent, Directory, DirectoryError, Enrollment, KeyPackage,
    LogSeq, PackageKind, PersonaId, Requester, Revocation, VerifiedDeviceLog,
};
use sovra_protocol::DeviceId;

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
        let seq = self.directory.next_log_seq(FIRST, persona).unwrap();
        self.directory
            .enroll_device(
                FIRST,
                persona,
                enrollment(persona, seq, device_key, ROOT, id(device_key)),
            )
            .unwrap();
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
    seq: LogSeq,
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
                .sign(&device.approval_message(persona, seq, approver))
                .to_bytes(),
        }),
        possession_sig: key(value)
            .sign(&device.possession_message(persona, seq))
            .to_bytes(),
        log_seq: seq,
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
    let valid = enrollment(persona, 2, NEW, ROOT, id(NEW));
    let mut modified = valid;
    modified.approval.as_mut().unwrap().approval_sig[0] ^= 1;
    let mut wrong_purpose = valid;
    wrong_purpose.possession_sig = key(NEW)
        .sign(&valid.device.approval_message(persona, 2, id(ROOT)))
        .to_bytes();
    let no_proof = Enrollment {
        possession_sig: [0; 64],
        ..valid
    };
    let same_key = enrollment(persona, 2, ROOT, ROOT, id(NEW));
    let other_signer = enrollment(persona, 2, NEW, OTHER, id(NEW));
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
    fixture.last = Some(fixture.directory.enroll_device(
        FIRST,
        persona,
        enrollment(persona, 2, NEW, ROOT, id(OTHER)),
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
    let mut record = Revocation {
        device: id(NEW),
        revoker: id(ROOT),
        signature: [0; 64],
        log_seq: 3,
    };
    record.signature = key(ROOT).sign(&record.signing_message(persona)).to_bytes();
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
    assert!(matches!(events[2], DeviceEvent::Revoked(_)));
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
    let DeviceEvent::Enrolled(ref mut record) = forged[1] else {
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
    for record in [
        enrollment(persona, 4, 4, NEW, id(4)),
        enrollment(persona, 4, 4, ROOT, id(NEW)),
    ] {
        assert_eq!(
            fixture.directory.enroll_device(FIRST, persona, record),
            Err(DirectoryError)
        );
    }
    assert_eq!(fixture.directory.device_log(persona).unwrap().len(), 3);
}

#[when("將核准證據改用於其他角色或過期序號")]
fn replay(world: &mut ScenarioWorld) {
    let fixture = &mut world.directory;
    let first = fixture.first();
    let second = fixture.second();
    let approval = enrollment(first, 2, NEW, ROOT, id(NEW));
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
