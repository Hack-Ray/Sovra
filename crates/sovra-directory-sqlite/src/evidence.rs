use serde::{Deserialize, Serialize};
use sovra_directory::{
    Approval, Device, DeviceEvent, DirectoryError, Enrollment, FallbackRotation, Revocation,
};
use sovra_protocol::DeviceId;

type Signature = ([u8; 32], [u8; 32]);

#[derive(Serialize, Deserialize)]
enum Evidence {
    Enrolled(Enrolled),
    Revoked(Revoked),
    EnrolledV2(Enrolled),
    RevokedV2(Revoked),
    FallbackRotated {
        device: u128,
        old_id: u128,
        new_id: u128,
        content_hash: [u8; 32],
        signature: Signature,
    },
}

#[derive(Serialize, Deserialize)]
struct Enrolled {
    device: u128,
    signing_key: [u8; 32],
    approval: Option<(u128, Signature)>,
    possession: Signature,
}

#[derive(Serialize, Deserialize)]
struct Revoked {
    device: u128,
    revoker: u128,
    signature: Signature,
}

pub(super) fn encode(event: DeviceEvent) -> Result<(u64, Vec<u8>), DirectoryError> {
    let (seq, evidence) = match event {
        DeviceEvent::Enrolled(record) => (record.log_seq, Evidence::Enrolled(record.into())),
        DeviceEvent::EnrolledV2(record) => (record.log_seq, Evidence::EnrolledV2(record.into())),
        DeviceEvent::Revoked(record) => (record.log_seq, Evidence::Revoked(record.into())),
        DeviceEvent::RevokedV2(record) => (record.log_seq, Evidence::RevokedV2(record.into())),
        DeviceEvent::FallbackRotated(record) => (
            record.log_seq,
            Evidence::FallbackRotated {
                device: record.device.0,
                old_id: record.old_id,
                new_id: record.new_id,
                content_hash: record.new_package_hash,
                signature: split(record.signature),
            },
        ),
    };
    Ok((
        seq,
        serde_json::to_vec(&evidence).map_err(|_| DirectoryError)?,
    ))
}

pub(super) fn decode(log_seq: u64, bytes: &[u8]) -> Result<DeviceEvent, DirectoryError> {
    let evidence = serde_json::from_slice(bytes).map_err(|_| DirectoryError)?;
    Ok(match evidence {
        Evidence::Enrolled(record) => DeviceEvent::Enrolled(record.into_event(log_seq)),
        Evidence::EnrolledV2(record) => DeviceEvent::EnrolledV2(record.into_event(log_seq)),
        Evidence::Revoked(record) => DeviceEvent::Revoked(record.into_event(log_seq)),
        Evidence::RevokedV2(record) => DeviceEvent::RevokedV2(record.into_event(log_seq)),
        Evidence::FallbackRotated {
            device,
            old_id,
            new_id,
            content_hash,
            signature,
        } => DeviceEvent::FallbackRotated(FallbackRotation {
            device: DeviceId(device),
            old_id,
            new_id,
            new_package_hash: content_hash,
            signature: join(signature),
            log_seq,
        }),
    })
}

impl From<Enrollment> for Enrolled {
    fn from(record: Enrollment) -> Self {
        Self {
            device: record.device.id.0,
            signing_key: record.device.signing_key,
            approval: record
                .approval
                .map(|approval| (approval.approver_device_id.0, split(approval.approval_sig))),
            possession: split(record.possession_sig),
        }
    }
}

impl Enrolled {
    fn into_event(self, log_seq: u64) -> Enrollment {
        Enrollment {
            device: Device {
                id: DeviceId(self.device),
                signing_key: self.signing_key,
            },
            approval: self.approval.map(|(device, signature)| Approval {
                approver_device_id: DeviceId(device),
                approval_sig: join(signature),
            }),
            possession_sig: join(self.possession),
            log_seq,
        }
    }
}

impl From<Revocation> for Revoked {
    fn from(record: Revocation) -> Self {
        Self {
            device: record.device.0,
            revoker: record.revoker.0,
            signature: split(record.signature),
        }
    }
}

impl Revoked {
    fn into_event(self, log_seq: u64) -> Revocation {
        Revocation {
            device: DeviceId(self.device),
            revoker: DeviceId(self.revoker),
            signature: join(self.signature),
            log_seq,
        }
    }
}

fn split(signature: [u8; 64]) -> Signature {
    let (left, right) = signature.split_at(32);
    (left.try_into().unwrap(), right.try_into().unwrap())
}

fn join((left, right): Signature) -> [u8; 64] {
    let mut signature = [0; 64];
    signature[..32].copy_from_slice(&left);
    signature[32..].copy_from_slice(&right);
    signature
}
