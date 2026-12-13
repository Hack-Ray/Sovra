use std::collections::{BTreeMap, BTreeSet};

use sovra_protocol::DeviceId;

use crate::{verify, Device, DirectoryError, PersonaId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageKind {
    OneTime,
    LastResort,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyPackage {
    pub id: u128,
    pub kind: PackageKind,
    pub bytes: Vec<u8>,
    pub signature: [u8; 64],
}

impl KeyPackage {
    pub fn signing_message(&self, persona: PersonaId, device: DeviceId) -> Vec<u8> {
        let purpose = match self.kind {
            PackageKind::OneTime => b"sovra/key-package/v2:".as_slice(),
            PackageKind::LastResort => b"sovra/key-package-last-resort/v2:".as_slice(),
        };
        [
            purpose,
            &persona.0.to_be_bytes(),
            &device.0.to_be_bytes(),
            &self.id.to_be_bytes(),
            &self.bytes,
        ]
        .concat()
    }
    pub(super) fn verify_signature(
        &self,
        persona: PersonaId,
        signer: Device,
    ) -> Result<(), DirectoryError> {
        verify(
            signer.signing_key,
            &self.signing_message(persona, signer.id),
            self.signature,
        )
        .then_some(())
        .ok_or(DirectoryError)
    }
}

#[derive(Default)]
pub(super) struct Packages {
    regular: BTreeMap<u128, KeyPackage>,
    spent: BTreeSet<u128>,
    last_resort: Option<KeyPackage>,
}

impl Packages {
    pub(super) fn upload(&mut self, package: KeyPackage) -> Result<(), DirectoryError> {
        if self.spent.contains(&package.id)
            || self.regular.contains_key(&package.id)
            || self
                .last_resort
                .as_ref()
                .is_some_and(|current| current.id == package.id)
        {
            return Err(DirectoryError);
        }
        match package.kind {
            PackageKind::OneTime => {
                self.regular.insert(package.id, package);
            }
            PackageKind::LastResort if self.last_resort.is_none() => {
                self.last_resort = Some(package)
            }
            PackageKind::LastResort => return Err(DirectoryError),
        }
        Ok(())
    }

    pub(super) fn take(&mut self) -> Option<KeyPackage> {
        if let Some((id, package)) = self.regular.pop_first() {
            self.spent.insert(id);
            Some(package)
        } else {
            self.last_resort.clone()
        }
    }
}
