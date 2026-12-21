pub mod activity;
mod device_log;
mod packages;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use ed25519_dalek::{Signature, VerifyingKey};
use sovra_protocol::DeviceId;

use device_log::{DeviceLog, EvidenceVersion};
use packages::Packages;

pub use device_log::{
    Approval, Device, DeviceEvent, Enrollment, FallbackRotation, LogPosition, LogSeq, Revocation,
    VerifiedDeviceLog,
};
pub use packages::{KeyPackage, PackageKind};

pub enum StoredPackage {
    Available(KeyPackage),
    Spent(u128),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct AccountId(pub u128);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PersonaId(pub u128);

/// Commit to a server-generated persona ID before the device signs its proof.
pub struct PersonaBootstrap {
    owner: AccountId,
    persona: PersonaId,
}

impl PersonaBootstrap {
    pub fn persona(&self) -> PersonaId {
        self.persona
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryError;

/// Only a lifetime failure allows a stored package to be skipped during take.
/// New packages and recipient verification reject both errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeafError {
    OutsideLifetime,
    Invalid,
}

impl From<LeafError> for DirectoryError {
    fn from(_: LeafError) -> Self {
        DirectoryError
    }
}

/// The account ID comes from the session. The directory validates the claimed
/// requester persona belongs to that account before consuming any package.
#[derive(Clone, Copy)]
pub struct Requester {
    pub account: AccountId,
    pub persona: PersonaId,
}

struct Persona {
    owner: AccountId,
    root: Device,
    log: DeviceLog,
    /// Server-side status (ADR-0002). It is not in the signed log, so clients
    /// cannot derive it from the evidence.
    deactivated: BTreeSet<DeviceId>,
}

impl Persona {
    /// A device that may still act: unrevoked in the signed log and not
    /// deactivated.
    fn active(&self, device: DeviceId) -> Option<Device> {
        self.log
            .active(device)
            .filter(|device| !self.deactivated.contains(&device.id))
    }
}

/// Reference directory for one process. Account IDs must come from verified
/// authentication, never directly from a request.
#[derive(Default)]
pub struct Directory {
    personas: BTreeMap<PersonaId, Persona>,
    device_personas: BTreeMap<DeviceId, PersonaId>,
    packages: BTreeMap<DeviceId, Packages>,
}

impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directory").finish_non_exhaustive()
    }
}

impl Directory {
    /// Rebuild a persona loaded from the server's trusted metadata store.
    pub fn restore_persona(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        events: &[DeviceEvent],
    ) -> Result<(), DirectoryError> {
        let Some(DeviceEvent::Enrolled(initial)) = events.first() else {
            return Err(DirectoryError);
        };
        if self.personas.contains_key(&persona) {
            return Err(DirectoryError);
        }
        let mut log = DeviceLog::empty();
        let mut devices = Vec::new();
        for event in events {
            log.apply(persona, initial.device, *event)?;
            if let DeviceEvent::Enrolled(record) | DeviceEvent::EnrolledV2(record) = event {
                if self.device_personas.contains_key(&record.device.id) {
                    return Err(DirectoryError);
                }
                devices.push(record.device.id);
            }
        }
        for device in devices {
            self.device_personas.insert(device, persona);
        }
        self.personas.insert(
            persona,
            Persona {
                owner: account,
                root: initial.device,
                log,
                deactivated: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Restore active inventory and replay tombstones from the same transaction.
    pub fn restore_packages(
        &mut self,
        persona: PersonaId,
        device: DeviceId,
        records: impl IntoIterator<Item = StoredPackage>,
    ) -> Result<(), DirectoryError> {
        let entry = self.personas.get(&persona).ok_or(DirectoryError)?;
        let log = &entry.log;
        if entry.active(device).is_none() || self.packages.contains_key(&device) {
            return Err(DirectoryError);
        }
        let mut stock = Packages::default();
        for record in records {
            match record {
                StoredPackage::Available(package) => {
                    log.verify_key_package(persona, device, &package)?;
                    stock.upload(package)?;
                }
                StoredPackage::Spent(id) => stock.restore_spent(id)?,
            }
        }
        self.packages.insert(device, stock);
        Ok(())
    }

    pub fn prepare_persona(&self, account: AccountId) -> Result<PersonaBootstrap, DirectoryError> {
        let mut bytes = [0_u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|_| DirectoryError)?;
        Ok(PersonaBootstrap {
            owner: account,
            persona: PersonaId(u128::from_be_bytes(bytes)),
        })
    }

    pub fn register_first_device(
        &mut self,
        account: AccountId,
        bootstrap: PersonaBootstrap,
        device: Device,
        possession_sig: [u8; 64],
    ) -> Result<(), DirectoryError> {
        if account != bootstrap.owner {
            return Err(DirectoryError);
        }
        let persona = bootstrap.persona;
        let mut log = DeviceLog::empty();
        log.apply(
            persona,
            device,
            DeviceEvent::Enrolled(Enrollment {
                device,
                approval: None,
                possession_sig,
                log_seq: 1,
            }),
        )?;
        if self.personas.contains_key(&persona) || self.device_personas.contains_key(&device.id) {
            return Err(DirectoryError);
        }

        self.personas.insert(
            persona,
            Persona {
                owner: account,
                root: device,
                log,
                deactivated: BTreeSet::new(),
            },
        );
        self.device_personas.insert(device.id, persona);
        Ok(())
    }

    pub fn next_log_seq(
        &self,
        account: AccountId,
        persona: PersonaId,
    ) -> Result<LogSeq, DirectoryError> {
        self.owned(account, persona)?.log.next_seq()
    }

    pub fn next_log_position(
        &self,
        account: AccountId,
        persona: PersonaId,
    ) -> Result<LogPosition, DirectoryError> {
        self.owned(account, persona)?.log.next_position()
    }

    pub fn enroll_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        record: Enrollment,
    ) -> Result<(), DirectoryError> {
        let persona_record = self
            .personas
            .get_mut(&persona)
            .filter(|record| record.owner == account)
            .ok_or(DirectoryError)?;

        if record
            .approval
            .is_some_and(|approval| persona_record.active(approval.approver_device_id).is_none())
        {
            return Err(DirectoryError);
        }
        // Verify the signed evidence before checking global device ID reuse.
        persona_record.log.verify_enrollment(
            persona,
            persona_record.root,
            record,
            EvidenceVersion::Chained,
        )?;
        if self.device_personas.contains_key(&record.device.id) {
            return Err(DirectoryError);
        }
        persona_record.log.commit_enrollment(persona, record);
        self.device_personas.insert(record.device.id, persona);
        Ok(())
    }

    pub fn revoke_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        record: Revocation,
    ) -> Result<(), DirectoryError> {
        let persona_record = self
            .personas
            .get_mut(&persona)
            .filter(|record| record.owner == account)
            .ok_or(DirectoryError)?;
        persona_record
            .active(record.revoker)
            .ok_or(DirectoryError)?;
        persona_record
            .log
            .apply(persona, persona_record.root, DeviceEvent::RevokedV2(record))?;
        self.packages.remove(&record.device);
        Ok(())
    }

    /// Mark a device deactivated after its inactivity period (ADR-0002). The
    /// signed log is unchanged: only a device can sign a revocation. The
    /// device can still be revoked, and it never becomes active again.
    pub fn deactivate_device(
        &mut self,
        persona: PersonaId,
        device: DeviceId,
    ) -> Result<(), DirectoryError> {
        let entry = self.personas.get_mut(&persona).ok_or(DirectoryError)?;
        entry.log.active(device).ok_or(DirectoryError)?;
        entry.deactivated.insert(device);
        self.packages.remove(&device);
        Ok(())
    }

    /// A deactivated device that has not been revoked.
    pub fn deactivated_device(&self, persona: PersonaId, device: DeviceId) -> Option<Device> {
        let entry = self.personas.get(&persona)?;
        entry
            .log
            .active(device)
            .filter(|device| entry.deactivated.contains(&device.id))
    }

    pub fn device_log(&self, persona: PersonaId) -> Result<&[DeviceEvent], DirectoryError> {
        self.personas
            .get(&persona)
            .map(|record| record.log.events.as_slice())
            .ok_or(DirectoryError)
    }

    /// The owning account, for callers that authorize with a verified session.
    /// Never expose it in a response or log.
    pub fn owner(&self, persona: PersonaId) -> Option<AccountId> {
        self.personas.get(&persona).map(|record| record.owner)
    }

    pub fn device(&self, persona: PersonaId, device: DeviceId) -> Option<Device> {
        self.personas.get(&persona)?.active(device)
    }

    pub fn upload_key_package(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        device: DeviceId,
        package: KeyPackage,
    ) -> Result<(), DirectoryError> {
        let target = self
            .owned(account, persona)?
            .active(device)
            .ok_or(DirectoryError)?;
        package.verify_signature(persona, target)?;
        self.packages.entry(device).or_default().upload(package)
    }

    pub fn take_key_package(
        &mut self,
        requester: Requester,
        persona: PersonaId,
        device: DeviceId,
    ) -> Result<Option<KeyPackage>, DirectoryError> {
        self.owned(requester.account, requester.persona)?;
        self.device(persona, device).ok_or(DirectoryError)?;
        Ok(self.packages.get_mut(&device).and_then(Packages::take))
    }

    pub fn rotate_fallback(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        rotation: FallbackRotation,
        package: KeyPackage,
    ) -> Result<(), DirectoryError> {
        let entry = self
            .personas
            .get_mut(&persona)
            .filter(|entry| entry.owner == account)
            .ok_or(DirectoryError)?;
        let signer = entry.active(rotation.device).ok_or(DirectoryError)?;
        package.verify_signature(persona, signer)?;
        let stock = self.packages.get_mut(&signer.id).ok_or(DirectoryError)?;
        if !rotation.matches(&package) || !stock.can_rotate(rotation.old_id, package.id) {
            return Err(DirectoryError);
        }
        entry
            .log
            .apply(persona, entry.root, DeviceEvent::FallbackRotated(rotation))?;
        stock.rotate(rotation.old_id, package);
        Ok(())
    }

    fn owned(&self, account: AccountId, persona: PersonaId) -> Result<&Persona, DirectoryError> {
        self.personas
            .get(&persona)
            .filter(|record| record.owner == account)
            .ok_or(DirectoryError)
    }
}

fn verify(public_key: [u8; 32], message: &[u8], signature: [u8; 64]) -> bool {
    VerifyingKey::from_bytes(&public_key).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(&signature))
            .is_ok()
    })
}
