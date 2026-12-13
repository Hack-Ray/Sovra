use std::collections::BTreeMap;

use sovra_protocol::DeviceId;

use crate::{verify, DirectoryError, KeyPackage, PersonaId};

pub type LogSeq = u64;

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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceEvent {
    Enrolled(Enrollment),
    Revoked(Revocation),
}

impl DeviceEvent {
    pub(super) fn seq(self) -> LogSeq {
        match self {
            Self::Enrolled(record) => record.log_seq,
            Self::Revoked(record) => record.log_seq,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeviceStatus {
    Active(Device),
    Revoked(Device),
}

pub(super) struct DeviceLog {
    pub(super) events: Vec<DeviceEvent>,
    devices: BTreeMap<DeviceId, DeviceStatus>,
}

impl DeviceLog {
    pub(super) fn empty() -> Self {
        Self {
            events: Vec::new(),
            devices: BTreeMap::new(),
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

    pub(super) fn apply(
        &mut self,
        persona: PersonaId,
        root: Device,
        event: DeviceEvent,
    ) -> Result<(), DirectoryError> {
        match event {
            DeviceEvent::Enrolled(record) => {
                self.verify_enrollment(persona, root, record)?;
                self.commit_enrollment(record);
            }
            DeviceEvent::Revoked(record) => {
                if event.seq() != self.next_seq()? {
                    return Err(DirectoryError);
                }
                self.revoke(persona, root, record)?;
                self.events.push(event);
            }
        }
        Ok(())
    }

    pub(super) fn verify_enrollment(
        &self,
        persona: PersonaId,
        root: Device,
        record: Enrollment,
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
            (true, None) if device == root => {}
            (false, Some(approval)) => {
                let signer = self
                    .active(approval.approver_device_id)
                    .ok_or(DirectoryError)?;
                if !verify(
                    signer.signing_key,
                    &device.approval_message(persona, seq, approval.approver_device_id),
                    approval.approval_sig,
                ) {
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

    pub(super) fn commit_enrollment(&mut self, record: Enrollment) {
        self.devices
            .insert(record.device.id, DeviceStatus::Active(record.device));
        self.events.push(DeviceEvent::Enrolled(record));
    }

    fn revoke(
        &mut self,
        persona: PersonaId,
        root: Device,
        record: Revocation,
    ) -> Result<(), DirectoryError> {
        if record.revoker != root.id && record.revoker != record.device {
            return Err(DirectoryError);
        }
        let signer = self.active(record.revoker).ok_or(DirectoryError)?;
        if !verify(
            signer.signing_key,
            &record.signing_message(persona),
            record.signature,
        ) {
            return Err(DirectoryError);
        }
        let device = self.active(record.device).ok_or(DirectoryError)?;
        self.devices
            .insert(device.id, DeviceStatus::Revoked(device));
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

    /// Verify a package against this persona's accepted history. The caller
    /// must still validate its MLS credentials and freshness.
    pub fn verify_key_package(
        &self,
        device: DeviceId,
        package: &KeyPackage,
    ) -> Result<(), DirectoryError> {
        let signer = self.active_device(device).ok_or(DirectoryError)?;
        package.verify_signature(self.persona, signer)
    }

    pub fn events(&self) -> &[DeviceEvent] {
        &self.log.events
    }
}
