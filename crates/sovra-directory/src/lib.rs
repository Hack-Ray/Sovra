use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

use sovra_ports::DeviceSignatureVerifier;
use sovra_protocol::DeviceId;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct AccountId(pub u128);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PersonaId(pub u128);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: DeviceId,
    pub signing_key: [u8; 32],
}

impl Device {
    pub fn enrollment_message(self, persona: PersonaId) -> Vec<u8> {
        [
            b"sovra/device-enrollment/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &self.id.0.to_be_bytes(),
            &self.signing_key,
        ]
        .concat()
    }
}

#[derive(Debug)]
pub struct Approval {
    pub device: DeviceId,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyPackage {
    pub id: u128,
    pub bytes: Vec<u8>,
    pub signature: [u8; 64],
}

impl KeyPackage {
    pub fn signing_message(&self, persona: PersonaId, device: DeviceId) -> Vec<u8> {
        [
            b"sovra/key-package/v1:".as_slice(),
            &persona.0.to_be_bytes(),
            &device.0.to_be_bytes(),
            &self.id.to_be_bytes(),
            &self.bytes,
        ]
        .concat()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryError {
    Forbidden,
    Duplicate,
    InvalidSignature,
}

#[derive(Debug)]
struct RegisteredDevice {
    persona: PersonaId,
    device: Device,
    packages: BTreeMap<u128, KeyPackage>,
    spent_packages: BTreeSet<u128>,
}

impl RegisteredDevice {
    fn new(persona: PersonaId, device: Device) -> Self {
        Self {
            persona,
            device,
            packages: BTreeMap::new(),
            spent_packages: BTreeSet::new(),
        }
    }
}

/// Reference directory for one process. The caller must supply account IDs
/// from verified authentication, never directly from a request.
#[derive(Debug)]
pub struct Directory<V> {
    verifier: V,
    personas: BTreeMap<PersonaId, AccountId>,
    devices: BTreeMap<DeviceId, RegisteredDevice>,
}

impl<V: DeviceSignatureVerifier> Directory<V> {
    pub fn new(verifier: V) -> Self {
        Self {
            verifier,
            personas: BTreeMap::new(),
            devices: BTreeMap::new(),
        }
    }

    pub fn register_first_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        device: Device,
        proof_of_possession: [u8; 64],
    ) -> Result<(), DirectoryError> {
        let Entry::Vacant(persona_slot) = self.personas.entry(persona) else {
            return Err(DirectoryError::Duplicate);
        };
        let Entry::Vacant(device_slot) = self.devices.entry(device.id) else {
            return Err(DirectoryError::Duplicate);
        };
        if !self.verifier.verify(
            &device.signing_key,
            &device.enrollment_message(persona),
            &proof_of_possession,
        ) {
            return Err(DirectoryError::InvalidSignature);
        }
        persona_slot.insert(account);
        device_slot.insert(RegisteredDevice::new(persona, device));
        Ok(())
    }

    pub fn enroll_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        device: Device,
        proof_of_possession: [u8; 64],
        approval: Approval,
    ) -> Result<(), DirectoryError> {
        if self.personas.get(&persona) != Some(&account) {
            return Err(DirectoryError::Forbidden);
        }
        let signer = self
            .devices
            .get(&approval.device)
            .filter(|record| record.persona == persona)
            .ok_or(DirectoryError::Forbidden)?;
        let message = device.enrollment_message(persona);
        if !self
            .verifier
            .verify(&signer.device.signing_key, &message, &approval.signature)
            || !self
                .verifier
                .verify(&device.signing_key, &message, &proof_of_possession)
        {
            return Err(DirectoryError::InvalidSignature);
        }
        let Entry::Vacant(slot) = self.devices.entry(device.id) else {
            return Err(DirectoryError::Duplicate);
        };
        slot.insert(RegisteredDevice::new(persona, device));
        Ok(())
    }

    pub fn device(&self, persona: PersonaId, device: DeviceId) -> Option<Device> {
        self.devices
            .get(&device)
            .filter(|record| record.persona == persona)
            .map(|record| record.device)
    }

    pub fn upload_key_package(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        device: DeviceId,
        package: KeyPackage,
    ) -> Result<(), DirectoryError> {
        if self.personas.get(&persona) != Some(&account) {
            return Err(DirectoryError::Forbidden);
        }
        let registered = self
            .devices
            .get_mut(&device)
            .filter(|record| record.persona == persona)
            .ok_or(DirectoryError::Forbidden)?;
        if !self.verifier.verify(
            &registered.device.signing_key,
            &package.signing_message(persona, device),
            &package.signature,
        ) {
            return Err(DirectoryError::InvalidSignature);
        }
        if registered.spent_packages.contains(&package.id) {
            return Err(DirectoryError::Duplicate);
        }
        let Entry::Vacant(slot) = registered.packages.entry(package.id) else {
            return Err(DirectoryError::Duplicate);
        };
        slot.insert(package);
        Ok(())
    }

    /// Consumes one package, leaving its ID used so the same signed package
    /// cannot be replayed. Call only after authorizing the requester separately.
    pub fn take_key_package(&mut self, persona: PersonaId, device: DeviceId) -> Option<KeyPackage> {
        let registered = self
            .devices
            .get_mut(&device)
            .filter(|record| record.persona == persona)?;
        let (id, package) = registered.packages.pop_first()?;
        registered.spent_packages.insert(id);
        Some(package)
    }
}
