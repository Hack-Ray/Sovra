use cucumber::{given, then, when};
use ed25519_dalek::{Signer as _, SigningKey};
use sovra_device_signatures::Ed25519Verifier;
use sovra_directory::{
    AccountId, Approval, Device, Directory, DirectoryError, KeyPackage, PersonaId,
};
use sovra_protocol::DeviceId;

use crate::sequencer::ScenarioWorld;

const ACCOUNT: AccountId = AccountId(1);
const PERSONA: PersonaId = PersonaId(1);
const OTHER: PersonaId = PersonaId(2);
const ROOT: DeviceId = DeviceId(1);
const NEW: DeviceId = DeviceId(3);

#[derive(Debug)]
pub(crate) struct Fixture {
    directory: Directory<Ed25519Verifier>,
    last: Option<Result<(), DirectoryError>>,
}

impl Default for Fixture {
    fn default() -> Self {
        Self {
            directory: Directory::new(Ed25519Verifier),
            last: None,
        }
    }
}

fn device(id: DeviceId, signer: &SigningKey) -> Device {
    Device {
        id,
        signing_key: signer.verifying_key().to_bytes(),
    }
}

fn fixture_key(value: u8) -> SigningKey {
    SigningKey::from_bytes(&[value; 32])
}

#[given("兩個角色各有一台已登錄且持有簽章金鑰的裝置")]
fn registered_devices(world: &mut ScenarioWorld) {
    for (persona, id, key) in [(PERSONA, ROOT, 1), (OTHER, DeviceId(2), 2)] {
        let signer = fixture_key(key);
        let initial = device(id, &signer);
        let proof = signer.sign(&initial.enrollment_message(persona)).to_bytes();
        world
            .directory
            .directory
            .register_first_device(ACCOUNT, persona, initial, proof)
            .unwrap();
    }
}

#[when("既有裝置為同角色的新裝置簽署核准")]
fn approve(world: &mut ScenarioWorld) {
    let new_signer = fixture_key(3);
    let new_device = device(NEW, &new_signer);
    let message = new_device.enrollment_message(PERSONA);
    let approval = Approval {
        device: ROOT,
        signature: fixture_key(1).sign(&message).to_bytes(),
    };
    world.directory.last = Some(world.directory.directory.enroll_device(
        ACCOUNT,
        PERSONA,
        new_device,
        new_signer.sign(&message).to_bytes(),
        approval,
    ));
}

#[then("目錄接受該裝置的原始公鑰")]
fn accepted(world: &mut ScenarioWorld) {
    assert_eq!(world.directory.last, Some(Ok(())));
    assert_eq!(
        world.directory.directory.device(PERSONA, NEW),
        Some(device(NEW, &fixture_key(3)))
    );
}

#[when("新裝置核准簽章遭修改或來自其他角色")]
fn invalid_approval(world: &mut ScenarioWorld) {
    let new_signer = fixture_key(3);
    let new_device = device(NEW, &new_signer);
    let message = new_device.enrollment_message(PERSONA);
    let possession = new_signer.sign(&message).to_bytes();
    let mut modified = fixture_key(1).sign(&message).to_bytes();
    modified[0] ^= 1;
    for (approval, proof, expected) in [
        (
            Approval {
                device: ROOT,
                signature: modified,
            },
            possession,
            DirectoryError::InvalidSignature,
        ),
        (
            Approval {
                device: ROOT,
                signature: fixture_key(1).sign(&message).to_bytes(),
            },
            [0; 64],
            DirectoryError::InvalidSignature,
        ),
        (
            Approval {
                device: DeviceId(2),
                signature: fixture_key(2).sign(&message).to_bytes(),
            },
            possession,
            DirectoryError::Forbidden,
        ),
    ] {
        assert_eq!(
            world
                .directory
                .directory
                .enroll_device(ACCOUNT, PERSONA, new_device, proof, approval),
            Err(expected)
        );
    }
}

#[then("目錄拒絕登錄新裝置")]
fn rejected(world: &mut ScenarioWorld) {
    assert_eq!(world.directory.directory.device(PERSONA, NEW), None);
}

fn signed_package() -> KeyPackage {
    let mut package = KeyPackage {
        id: 1,
        bytes: vec![1, 2, 3],
        signature: [0; 64],
    };
    package.signature = fixture_key(1)
        .sign(&package.signing_message(PERSONA, ROOT))
        .to_bytes();
    package
}

#[when("已登錄裝置上傳帶有簽章的 KeyPackage")]
fn upload(world: &mut ScenarioWorld) {
    world
        .directory
        .directory
        .upload_key_package(ACCOUNT, PERSONA, ROOT, signed_package())
        .unwrap();
}

#[then("目錄拒絕以原簽章替換內容")]
fn reject_substitution(world: &mut ScenarioWorld) {
    let mut modified = signed_package();
    modified.bytes[0] ^= 1;
    assert_eq!(
        world
            .directory
            .directory
            .upload_key_package(ACCOUNT, PERSONA, ROOT, modified),
        Err(DirectoryError::InvalidSignature)
    );
}

#[then("取用後再次上傳同一個 KeyPackage 不會補回庫存")]
fn consume_once(world: &mut ScenarioWorld) {
    let directory = &mut world.directory.directory;
    assert_eq!(
        directory.take_key_package(PERSONA, ROOT),
        Some(signed_package())
    );
    assert_eq!(
        directory.upload_key_package(ACCOUNT, PERSONA, ROOT, signed_package()),
        Err(DirectoryError::Duplicate)
    );
    assert_eq!(directory.take_key_package(PERSONA, ROOT), None);
}

#[when("既有裝置核准使用其他角色裝置識別的新裝置")]
fn duplicate_device_id(world: &mut ScenarioWorld) {
    let signer = fixture_key(3);
    let duplicate = device(DeviceId(2), &signer);
    let message = duplicate.enrollment_message(PERSONA);
    world.directory.last = Some(world.directory.directory.enroll_device(
        ACCOUNT,
        PERSONA,
        duplicate,
        signer.sign(&message).to_bytes(),
        Approval {
            device: ROOT,
            signature: fixture_key(1).sign(&message).to_bytes(),
        },
    ));
}

#[then("目錄拒絕重複的裝置識別且保留原裝置")]
fn reject_duplicate_device_id(world: &mut ScenarioWorld) {
    assert_eq!(world.directory.last, Some(Err(DirectoryError::Duplicate)));
    assert_eq!(world.directory.directory.device(PERSONA, DeviceId(2)), None);
    assert_eq!(
        world.directory.directory.device(OTHER, DeviceId(2)),
        Some(device(DeviceId(2), &fixture_key(2)))
    );
}
