use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sovra_protocol::DeviceId;

use crate::{verify, DirectoryError, KeyPackage, PackageKind, PersonaId};

pub type LogSeq = u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogPosition {
    pub seq: LogSeq,
    pub previous_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: DeviceId,
    pub signing_key: [u8; 32],
}

impl Device {
    pub fn possession_message(self, persona: PersonaId, seq: LogSeq) -> Vec<u8> {
        [
            b"sovra/device-possess/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &seq.to_be_bytes(),
            &self.id.0.to_be_bytes(),
            &self.signing_key,
        ]
        .concat()
    }

    pub fn approval_message(self, persona: PersonaId, seq: LogSeq, approver: DeviceId) -> Vec<u8> {
        [
            b"sovra/device-approve/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &seq.to_be_bytes(),
            &approver.0.to_be_bytes(),
            &self.id.0.to_be_bytes(),
            &self.signing_key,
        ]
        .concat()
    }

    pub fn approval_message_v2(
        self,
        persona: PersonaId,
        position: LogPosition,
        approver: DeviceId,
    ) -> Vec<u8> {
        [
            b"sovra/device-approve/v2:".as_slice(),
            &persona.0.to_be_bytes(),
            &position.seq.to_be_bytes(),
            &position.previous_hash,
            &approver.0.to_be_bytes(),
            &self.id.0.to_be_bytes(),
            &self.signing_key,
        ]
        .concat()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Approval {
    pub approver_device_id: DeviceId,
    pub approval_sig: [u8; 64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub device: Device,
    pub approval: Option<Approval>,
    pub possession_sig: [u8; 64],
    pub log_seq: LogSeq,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revocation {
    pub device: DeviceId,
    pub revoker: DeviceId,
    pub signature: [u8; 64],
    pub log_seq: LogSeq,
}

impl Revocation {
    pub fn signing_message(self, persona: PersonaId) -> Vec<u8> {
        [
            b"sovra/device-revoke/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &self.log_seq.to_be_bytes(),
            &self.revoker.0.to_be_bytes(),
            &self.device.0.to_be_bytes(),
        ]
        .concat()
    }

    pub fn signing_message_v2(self, persona: PersonaId, previous_hash: [u8; 32]) -> Vec<u8> {
        [
            b"sovra/device-revoke/v2:".as_slice(),
            &persona.0.to_be_bytes(),
            &self.log_seq.to_be_bytes(),
            &previous_hash,
            &self.revoker.0.to_be_bytes(),
            &self.device.0.to_be_bytes(),
        ]
        .concat()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FallbackRotation {
    pub device: DeviceId,
    pub old_id: u128,
    pub new_id: u128,
    pub new_package_hash: [u8; 32],
    pub signature: [u8; 64],
    pub log_seq: LogSeq,
}

impl FallbackRotation {
    pub fn signing_message(self, persona: PersonaId, previous_hash: [u8; 32]) -> Vec<u8> {
        [
            b"sovra/key-package-rotate/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &self.log_seq.to_be_bytes(),
            &previous_hash,
            &self.device.0.to_be_bytes(),
            &self.old_id.to_be_bytes(),
            &self.new_id.to_be_bytes(),
            &self.new_package_hash,
        ]
        .concat()
    }

    pub(super) fn matches(self, package: &KeyPackage) -> bool {
        package.kind == PackageKind::LastResort
            && package.id == self.new_id
            && package.content_hash() == self.new_package_hash
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceEvent {
    Enrolled(Enrollment),
    Revoked(Revocation),
    EnrolledV2(Enrollment),
    RevokedV2(Revocation),
    FallbackRotated(FallbackRotation),
}

impl DeviceEvent {
    pub(super) fn seq(self) -> LogSeq {
        match self {
            Self::Enrolled(record) | Self::EnrolledV2(record) => record.log_seq,
            Self::Revoked(record) | Self::RevokedV2(record) => record.log_seq,
            Self::FallbackRotated(record) => record.log_seq,
        }
    }

    fn version(self) -> EvidenceVersion {
        match self {
            Self::Enrolled(_) | Self::Revoked(_) => EvidenceVersion::Legacy,
            _ => EvidenceVersion::Chained,
        }
    }

    fn hash(self, persona: PersonaId, previous_hash: [u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"sovra/device-log/v1:");
        hash.update(previous_hash);
        match self {
            Self::Enrolled(record) | Self::EnrolledV2(record) => {
                let version = self.version();
                hash.update([0, version as u8]);
                hash.update(record.device.possession_message(persona, record.log_seq));
                hash.update(record.possession_sig);
                if let Some(approval) = record.approval {
                    hash.update([1]);
                    hash.update(approval.approver_device_id.0.to_be_bytes());
                    hash.update(approval.approval_sig);
                } else {
                    hash.update([0]);
                }
            }
            Self::Revoked(record) | Self::RevokedV2(record) => {
                hash.update([1, self.version() as u8]);
                hash.update(record.signing_message(persona));
                hash.update(record.signature);
            }
            Self::FallbackRotated(record) => {
                hash.update([2, self.version() as u8]);
                hash.update(record.signing_message(persona, previous_hash));
                hash.update(record.signature);
            }
        }
        hash.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EvidenceVersion {
    Legacy = 1,
    Chained = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeviceStatus {
    Active(Device),
    Revoked(Device),
}

struct FallbackHistory {
    current: FallbackRotation,
    retired: BTreeSet<u128>,
}

pub(super) struct DeviceLog {
    pub(super) events: Vec<DeviceEvent>,
    devices: BTreeMap<DeviceId, DeviceStatus>,
    fallbacks: BTreeMap<DeviceId, FallbackHistory>,
    head: [u8; 32],
    version: EvidenceVersion,
}

impl DeviceLog {
    pub(super) fn verify_key_package(
        &self,
        persona: PersonaId,
        device: DeviceId,
        package: &KeyPackage,
    ) -> Result<(), DirectoryError> {
        let signer = self.active(device).ok_or(DirectoryError)?;
        if package.kind == PackageKind::LastResort
            && self
                .fallbacks
                .get(&device)
                .is_some_and(|history| !history.current.matches(package))
        {
            return Err(DirectoryError);
        }
        package.verify_signature(persona, signer)
    }

    pub(super) fn empty() -> Self {
        Self {
            events: Vec::new(),
            devices: BTreeMap::new(),
            fallbacks: BTreeMap::new(),
            head: [0; 32],
            version: EvidenceVersion::Legacy,
        }
    }

    pub(super) fn active(&self, device: DeviceId) -> Option<Device> {
        match self.devices.get(&device) {
            Some(DeviceStatus::Active(device)) => Some(*device),
            _ => None,
        }
    }

    pub(super) fn next_seq(&self) -> Result<LogSeq, DirectoryError> {
        self.events
            .last()
            .map_or(Some(1), |event| event.seq().checked_add(1))
            .ok_or(DirectoryError)
    }

    pub(super) fn next_position(&self) -> Result<LogPosition, DirectoryError> {
        Ok(LogPosition {
            seq: self.next_seq()?,
            previous_hash: self.head,
        })
    }

    pub(super) fn apply(
        &mut self,
        persona: PersonaId,
        root: Device,
        event: DeviceEvent,
    ) -> Result<(), DirectoryError> {
        let version = event.version();
        if event.seq() != self.next_seq()?
            || (self.version == EvidenceVersion::Chained && version == EvidenceVersion::Legacy)
        {
            return Err(DirectoryError);
        }
        match event {
            DeviceEvent::Enrolled(record) | DeviceEvent::EnrolledV2(record) => {
                self.verify_enrollment(persona, root, record, version)?;
                self.insert_device(record.device);
            }
            DeviceEvent::Revoked(record) | DeviceEvent::RevokedV2(record) => {
                self.revoke(persona, root, record, version)?;
            }
            DeviceEvent::FallbackRotated(record) => self.rotate(persona, record)?,
        }
        self.append(persona, event);
        Ok(())
    }

    pub(super) fn verify_enrollment(
        &self,
        persona: PersonaId,
        root: Device,
        record: Enrollment,
        version: EvidenceVersion,
    ) -> Result<(), DirectoryError> {
        if record.log_seq != self.next_seq()? {
            return Err(DirectoryError);
        }
        let device = record.device;
        let seq = record.log_seq;

        if !verify(
            device.signing_key,
            &device.possession_message(persona, seq),
            record.possession_sig,
        ) {
            return Err(DirectoryError);
        }
        match (self.events.is_empty(), record.approval) {
            (true, None) if device == root && version == EvidenceVersion::Legacy => {}
            (false, Some(approval)) => {
                let signer = self
                    .active(approval.approver_device_id)
                    .ok_or(DirectoryError)?;
                let message = match version {
                    EvidenceVersion::Legacy => {
                        device.approval_message(persona, seq, approval.approver_device_id)
                    }
                    EvidenceVersion::Chained => device.approval_message_v2(
                        persona,
                        self.next_position()?,
                        approval.approver_device_id,
                    ),
                };
                if !verify(signer.signing_key, &message, approval.approval_sig) {
                    return Err(DirectoryError);
                }
            }
            _ => return Err(DirectoryError),
        }
        if self.devices.values().any(|state| match state {
            DeviceStatus::Active(previous) | DeviceStatus::Revoked(previous) => {
                previous.signing_key == device.signing_key
            }
        }) {
            return Err(DirectoryError);
        }
        if self.devices.contains_key(&device.id) {
            return Err(DirectoryError);
        }
        Ok(())
    }

    pub(super) fn commit_enrollment(&mut self, persona: PersonaId, record: Enrollment) {
        self.insert_device(record.device);
        self.append(persona, DeviceEvent::EnrolledV2(record));
    }

    fn insert_device(&mut self, device: Device) {
        self.devices.insert(device.id, DeviceStatus::Active(device));
    }

    fn append(&mut self, persona: PersonaId, event: DeviceEvent) {
        self.head = event.hash(persona, self.head);
        self.version = event.version();
        self.events.push(event);
    }

    fn revoke(
        &mut self,
        persona: PersonaId,
        root: Device,
        record: Revocation,
        version: EvidenceVersion,
    ) -> Result<(), DirectoryError> {
        if version == EvidenceVersion::Legacy
            && record.revoker != root.id
            && record.revoker != record.device
        {
            return Err(DirectoryError);
        }
        let signer = self.active(record.revoker).ok_or(DirectoryError)?;
        let message = match version {
            EvidenceVersion::Legacy => record.signing_message(persona),
            EvidenceVersion::Chained => record.signing_message_v2(persona, self.head),
        };
        if !verify(signer.signing_key, &message, record.signature) {
            return Err(DirectoryError);
        }
        let device = self.active(record.device).ok_or(DirectoryError)?;
        self.devices
            .insert(device.id, DeviceStatus::Revoked(device));
        Ok(())
    }

    fn rotate(
        &mut self,
        persona: PersonaId,
        record: FallbackRotation,
    ) -> Result<(), DirectoryError> {
        let signer = self.active(record.device).ok_or(DirectoryError)?;
        if record.old_id == record.new_id
            || self.fallbacks.get(&record.device).is_some_and(|history| {
                history.current.new_id != record.old_id || history.retired.contains(&record.new_id)
            })
            || !verify(
                signer.signing_key,
                &record.signing_message(persona, self.head),
                record.signature,
            )
        {
            return Err(DirectoryError);
        }
        let history = self
            .fallbacks
            .entry(record.device)
            .or_insert_with(|| FallbackHistory {
                current: record,
                retired: BTreeSet::new(),
            });
        history.retired.insert(record.old_id);
        history.current = record;
        Ok(())
    }
}

/// A client's accepted device history. Create it with a device already
/// authenticated independently of the server (for example with QR verification).
pub struct VerifiedDeviceLog {
    persona: PersonaId,
    trusted_root: Device,
    log: DeviceLog,
}

impl VerifiedDeviceLog {
    pub fn new(persona: PersonaId, trusted_root: Device) -> Self {
        Self {
            persona,
            trusted_root,
            log: DeviceLog::empty(),
        }
    }

    /// Keep the accepted prefix across refreshes. Unauthenticated first-fetch
    /// freshness requires an external checkpoint or transparency mechanism.
    pub fn update(&mut self, events: &[DeviceEvent]) -> Result<(), DirectoryError> {
        if events.is_empty() || !events.starts_with(&self.log.events) {
            return Err(DirectoryError);
        }
        let mut candidate = DeviceLog::empty();
        for event in events {
            candidate.apply(self.persona, self.trusted_root, *event)?;
        }
        self.log = candidate;
        Ok(())
    }

    pub fn active_device(&self, id: DeviceId) -> Option<Device> {
        self.log.active(id)
    }

    pub fn next_log_position(&self) -> Result<LogPosition, DirectoryError> {
        self.log.next_position()
    }

    /// Verify a package against this persona's accepted history. The caller
    /// must still validate its MLS credentials and freshness.
    pub fn verify_key_package(
        &self,
        device: DeviceId,
        package: &KeyPackage,
    ) -> Result<(), DirectoryError> {
        self.log.verify_key_package(self.persona, device, package)
    }

    pub fn events(&self) -> &[DeviceEvent] {
        &self.log.events
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn device(id: u8) -> (Device, SigningKey) {
        let key = SigningKey::from_bytes(&[id; 32]);
        let device = Device {
            id: DeviceId(u128::from(id)),
            signing_key: key.verifying_key().to_bytes(),
        };
        (device, key)
    }

    fn legacy_enrollment(
        persona: PersonaId,
        seq: LogSeq,
        device: Device,
        key: &SigningKey,
        approver: Device,
        approver_key: &SigningKey,
    ) -> Enrollment {
        let mut message = b"sovra/device-approve/v1:".to_vec();
        message.extend(persona.0.to_be_bytes());
        message.extend(seq.to_be_bytes());
        message.extend(approver.id.0.to_be_bytes());
        message.extend(device.id.0.to_be_bytes());
        message.extend(device.signing_key);

        Enrollment {
            device,
            approval: Some(Approval {
                approver_device_id: approver.id,
                approval_sig: approver_key.sign(&message).to_bytes(),
            }),
            possession_sig: key
                .sign(&device.possession_message(persona, seq))
                .to_bytes(),
            log_seq: seq,
        }
    }

    #[test]
    fn accepts_v1_history_before_upgrade_and_preserves_v2_after_rejected_downgrade() {
        let persona = PersonaId(100);
        let (root, root_key) = device(1);
        let (old, old_key) = device(2);
        let (new, new_key) = device(3);
        let (other, other_key) = device(4);
        let mut history = vec![
            DeviceEvent::Enrolled(Enrollment {
                device: root,
                approval: None,
                possession_sig: root_key
                    .sign(&root.possession_message(persona, 1))
                    .to_bytes(),
                log_seq: 1,
            }),
            DeviceEvent::Enrolled(legacy_enrollment(
                persona, 2, old, &old_key, root, &root_key,
            )),
        ];
        let mut revocation = b"sovra/device-revoke/v1:".to_vec();
        revocation.extend(persona.0.to_be_bytes());
        revocation.extend(3_u64.to_be_bytes());
        revocation.extend(root.id.0.to_be_bytes());
        revocation.extend(old.id.0.to_be_bytes());
        history.push(DeviceEvent::Revoked(Revocation {
            device: old.id,
            revoker: root.id,
            signature: root_key.sign(&revocation).to_bytes(),
            log_seq: 3,
        }));
        let mut client = VerifiedDeviceLog::new(persona, root);
        client.update(&history).unwrap();
        assert_eq!(client.active_device(old.id), None);

        let position = client.next_log_position().unwrap();
        history.push(DeviceEvent::EnrolledV2(Enrollment {
            device: new,
            approval: Some(Approval {
                approver_device_id: root.id,
                approval_sig: root_key
                    .sign(&new.approval_message_v2(persona, position, root.id))
                    .to_bytes(),
            }),
            possession_sig: new_key
                .sign(&new.possession_message(persona, position.seq))
                .to_bytes(),
            log_seq: position.seq,
        }));
        client.update(&history).unwrap();
        assert_eq!(client.active_device(new.id), Some(new));

        history.push(DeviceEvent::Enrolled(legacy_enrollment(
            persona, 5, other, &other_key, root, &root_key,
        )));
        assert_eq!(client.update(&history), Err(DirectoryError));
        assert_eq!(client.active_device(other.id), None);
        assert_eq!(client.active_device(new.id), Some(new));
    }
}
