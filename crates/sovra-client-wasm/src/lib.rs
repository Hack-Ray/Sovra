use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const SNAPSHOT_VERSION: u8 = 1;
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Deserialize, Serialize)]
struct Commit {
    packet: Vec<u8>,
    welcome: Vec<u8>,
}

#[derive(Deserialize)]
struct StoredDevice {
    version: u8,
    label: String,
    signer: SignatureKeyPair,
    storage: Vec<(Vec<u8>, Vec<u8>)>,
    group_id: Option<Vec<u8>>,
    pending: Option<Commit>,
    accepted: Option<Commit>,
}

#[derive(Serialize)]
struct DeviceSnapshot<'a> {
    version: u8,
    label: &'a str,
    signer: &'a SignatureKeyPair,
    storage: Vec<(&'a Vec<u8>, &'a Vec<u8>)>,
    group_id: Option<&'a [u8]>,
    pending: &'a Option<Commit>,
    accepted: &'a Option<Commit>,
}

#[wasm_bindgen]
pub struct Device {
    provider: OpenMlsRustCrypto,
    label: String,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
    pending: Option<Commit>,
    accepted: Option<Commit>,
}

#[derive(Debug, PartialEq, Eq)]
enum ApplicationFailure {
    Unreadable(&'static str),
    Retry(&'static str),
}

impl ApplicationFailure {
    fn into_js_error(self) -> JsError {
        match self {
            Self::Unreadable(message) | Self::Retry(message) => JsError::new(message),
        }
    }
}

#[wasm_bindgen]
impl Device {
    #[wasm_bindgen(constructor)]
    pub fn new(label: &str) -> Result<Device, JsError> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm())
            .map_err(|_| JsError::new("could not generate device signing key"))?;
        let credential = credential(label, &signer);
        Ok(Self {
            provider,
            label: label.to_owned(),
            signer,
            credential,
            group: None,
            pending: None,
            accepted: None,
        })
    }

    /// The worker seals these bytes before writing them to persistent storage.
    pub fn snapshot(&self) -> Result<Vec<u8>, JsError> {
        let storage = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| JsError::new("could not read device storage"))?;
        let mut entries: Vec<_> = storage.iter().collect();
        entries.sort_unstable_by_key(|(key, _)| *key);
        serde_json::to_vec(&DeviceSnapshot {
            version: SNAPSHOT_VERSION,
            label: &self.label,
            signer: &self.signer,
            storage: entries,
            group_id: self.group.as_ref().map(|group| group.group_id().as_slice()),
            pending: &self.pending,
            accepted: &self.accepted,
        })
        .map_err(|_| JsError::new("could not serialize device state"))
    }

    pub fn restore(snapshot: &[u8]) -> Result<Device, JsError> {
        let state: StoredDevice = serde_json::from_slice(snapshot)
            .map_err(|_| JsError::new("invalid stored device state"))?;
        if state.version != SNAPSHOT_VERSION {
            return Err(JsError::new("unsupported stored device version"));
        }
        let provider = OpenMlsRustCrypto::default();
        *provider
            .storage()
            .values
            .write()
            .map_err(|_| JsError::new("could not restore device storage"))? =
            state.storage.into_iter().collect();
        let group = state
            .group_id
            .map(|id| {
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&id))
                    .map_err(|_| JsError::new("could not restore group"))?
                    .ok_or_else(|| JsError::new("stored group is missing"))
            })
            .transpose()?;
        if group.as_ref().and_then(MlsGroup::pending_commit).is_some() != state.pending.is_some()
            || (group.is_none() && state.accepted.is_some())
        {
            return Err(JsError::new("inconsistent stored commit state"));
        }
        let credential = credential(&state.label, &state.signer);
        Ok(Self {
            provider,
            label: state.label,
            signer: state.signer,
            credential,
            group,
            pending: state.pending,
            accepted: state.accepted,
        })
    }

    pub fn key_package(&self) -> Result<Vec<u8>, JsError> {
        require_idle(self.group.is_none())?;
        let bundle = KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(|_| JsError::new("could not generate KeyPackage"))?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| JsError::new("could not serialize KeyPackage"))
    }

    pub fn create_group(&mut self, package: &[u8]) -> Result<Vec<u8>, JsError> {
        require_idle(self.group.is_none())?;
        let peer = KeyPackageIn::tls_deserialize_exact(package)
            .and_then(|package| {
                package
                    .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| tls_codec::Error::InvalidInput)
            })
            .map_err(|_| JsError::new("invalid peer KeyPackage"))?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential.clone(),
        )
        .map_err(|_| JsError::new("could not initialize group"))?;
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[peer])
            .map_err(|_| JsError::new("could not add peer"))?;
        let packet = encode(&commit)?;
        self.pending = Some(Commit {
            packet: packet.clone(),
            welcome: encode(&welcome)?,
        });
        self.group = Some(group);
        Ok(packet)
    }

    pub fn join(&mut self, packet: &[u8]) -> Result<(), JsError> {
        require_idle(self.group.is_none())?;
        let MlsMessageBodyIn::Welcome(welcome) = decode(packet).map_err(JsError::new)?.extract()
        else {
            return Err(JsError::new("expected a Welcome packet"));
        };
        let config = MlsGroupJoinConfig::builder()
            .max_past_epochs(0)
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .and_then(|staged| staged.into_group(&self.provider))
            .map_err(|_| JsError::new("could not join group"))?;
        self.group = Some(group);
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.require_active_group()?;
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let packet = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|_| JsError::new("could not encrypt message"))?;
        encode(&packet)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsError> {
        self.decrypt_application(packet, None)
            .map_err(ApplicationFailure::into_js_error)
    }

    /// `epoch_bound` is the latest epoch the sequencer had accepted when the
    /// group log covered this delivery, as the gateway reports it (ADR-0008).
    /// A packet newer than the group stays retryable until the group reaches
    /// the bound; after that it can never be read.
    pub fn decrypt_received(
        &mut self,
        packet: &[u8],
        epoch_bound: u64,
    ) -> Result<Option<Vec<u8>>, JsError> {
        match self.decrypt_application(packet, Some(epoch_bound)) {
            Ok(plaintext) => Ok(Some(plaintext)),
            Err(ApplicationFailure::Unreadable(_)) => Ok(None),
            Err(error) => Err(error.into_js_error()),
        }
    }

    pub fn create_commit(&mut self) -> Result<Vec<u8>, JsError> {
        self.require_active_group()?;
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let (message, _, _) = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|_| JsError::new("could not create commit"))?
            .into_contents();
        let packet = encode(&message)?;
        self.pending = Some(Commit {
            packet: packet.clone(),
            welcome: Vec::new(),
        });
        Ok(packet)
    }

    /// Call only for a commit accepted by the sequencer. The initial Welcome can
    /// be distributed only after the creator merges its own accepted commit.
    pub fn apply_commit(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsError> {
        if let Some(accepted) = self
            .accepted
            .as_ref()
            .filter(|commit| commit.packet == packet)
        {
            return Ok(accepted.welcome.clone());
        }
        let group = self.group.as_mut().ok_or_else(no_group)?;
        if let Some(pending) = &self.pending {
            if pending.packet == packet {
                group
                    .merge_pending_commit(&self.provider)
                    .map_err(|_| JsError::new("could not apply local commit"))?;
                let welcome = pending.welcome.clone();
                self.accepted = self.pending.take();
                return Ok(welcome);
            }
            if !pending.welcome.is_empty() {
                return Err(JsError::new("initial commit is still pending"));
            }
        }

        let message = protocol_message(packet, ContentType::Commit).map_err(JsError::new)?;
        let content = group
            .process_message(&self.provider, message)
            .map_err(|_| JsError::new("could not process commit"))?
            .into_content();
        let ProcessedMessageContent::StagedCommitMessage(commit) = content else {
            return Err(JsError::new("expected a commit"));
        };
        group
            .merge_staged_commit(&self.provider, *commit)
            .map_err(|_| JsError::new("could not apply peer commit"))?;
        self.pending = None;
        self.accepted = Some(Commit {
            packet: packet.to_vec(),
            welcome: Vec::new(),
        });
        Ok(Vec::new())
    }

    pub fn pending_commit(&self) -> Vec<u8> {
        self.pending
            .as_ref()
            .map_or_else(Vec::new, |commit| commit.packet.clone())
    }
}

impl Device {
    fn require_active_group(&self) -> Result<(), JsError> {
        if self.initial_commit_pending() {
            return Err(JsError::new("initial commit is still pending"));
        }
        Ok(())
    }

    fn initial_commit_pending(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|commit| !commit.welcome.is_empty())
    }

    fn decrypt_application(
        &mut self,
        packet: &[u8],
        epoch_bound: Option<u64>,
    ) -> Result<Vec<u8>, ApplicationFailure> {
        if self.initial_commit_pending() {
            return Err(ApplicationFailure::Retry("initial commit is still pending"));
        }
        let group = self
            .group
            .as_mut()
            .ok_or(ApplicationFailure::Retry("device has no active group"))?;
        let message = protocol_message(packet, ContentType::Application)
            .map_err(ApplicationFailure::Unreadable)?;
        if message.epoch() > group.epoch() {
            if epoch_bound.is_some_and(|bound| group.epoch().as_u64() >= bound) {
                return Err(ApplicationFailure::Unreadable(
                    "epoch is newer than the sequencer accepted",
                ));
            }
            return Err(ApplicationFailure::Retry("group needs an epoch update"));
        }
        if message.epoch() < group.epoch() {
            return Err(ApplicationFailure::Unreadable("past epoch is unavailable"));
        }
        let content = group
            .process_message(&self.provider, message)
            .map_err(classify_application_error)?
            .into_content();
        match content {
            ProcessedMessageContent::ApplicationMessage(message) => Ok(message.into_bytes()),
            _ => Err(ApplicationFailure::Unreadable(
                "expected an application message",
            )),
        }
    }
}

fn classify_application_error<E>(error: ProcessMessageError<E>) -> ApplicationFailure {
    const MESSAGE: &str = "could not decrypt message";
    match error {
        ProcessMessageError::IncompatibleWireFormat
        | ProcessMessageError::UnauthorizedExternalApplicationMessage
        | ProcessMessageError::ValidationError(
            ValidationError::UnencryptedApplicationMessage
            | ValidationError::WrongGroupId
            | ValidationError::WrongWireFormat
            | ValidationError::NonMemberApplicationMessage
            | ValidationError::InvalidSignature
            | ValidationError::UnknownMember
            | ValidationError::CannotDecryptOwnMessage
            | ValidationError::MissingMembershipTag
            | ValidationError::InvalidMembershipTag
            | ValidationError::UnableToDecrypt(
                MessageDecryptionError::WrongWireFormat
                | MessageDecryptionError::MalformedContent
                | MessageDecryptionError::AeadError
                | MessageDecryptionError::GenerationOutOfBound
                | MessageDecryptionError::SecretTreeError(
                    SecretTreeError::SecretReuseError
                    | SecretTreeError::IndexOutOfBounds
                    | SecretTreeError::RatchetTooLong
                    | SecretTreeError::TooDistantInThePast
                    | SecretTreeError::TooDistantInTheFuture,
                ),
            ),
        ) => ApplicationFailure::Unreadable(MESSAGE),
        _ => ApplicationFailure::Retry(MESSAGE),
    }
}

fn credential(label: &str, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(label.as_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

fn require_idle(idle: bool) -> Result<(), JsError> {
    if idle {
        Ok(())
    } else {
        Err(JsError::new("device already belongs to a group"))
    }
}

fn no_group() -> JsError {
    JsError::new("device has no active group")
}

fn encode(message: &MlsMessageOut) -> Result<Vec<u8>, JsError> {
    message
        .to_bytes()
        .map_err(|_| JsError::new("could not serialize MLS message"))
}

fn decode(packet: &[u8]) -> Result<MlsMessageIn, &'static str> {
    MlsMessageIn::tls_deserialize_exact(packet).map_err(|_| "invalid MLS message")
}

fn protocol_message(packet: &[u8], expected: ContentType) -> Result<ProtocolMessage, &'static str> {
    let message = decode(packet)?
        .try_into_protocol_message()
        .map_err(|_| "expected an MLS protocol message")?;
    if message.content_type() != expected {
        return Err("unexpected MLS content type");
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_invitation_and_persists_the_accepted_commit() {
        let mut alice = Device::new("alice").unwrap();
        let bob = Device::new("bob").unwrap();
        let package = bob.key_package().unwrap();
        let mut bob = Device::restore(&bob.snapshot().unwrap()).unwrap();

        let initial = alice.create_group(&package).unwrap();
        let mut alice = Device::restore(&alice.snapshot().unwrap()).unwrap();
        assert_eq!(alice.pending_commit(), initial);
        assert_eq!(alice.group.as_ref().unwrap().epoch().as_u64(), 0);
        let welcome = alice.apply_commit(&initial).unwrap();
        assert!(alice.pending_commit().is_empty());
        assert!(!welcome.is_empty());
        bob.join(&welcome).unwrap();

        let mut alice = Device::restore(&alice.snapshot().unwrap()).unwrap();
        assert_eq!(alice.apply_commit(&initial).unwrap(), welcome);
        let ciphertext = alice.encrypt(b"hello").unwrap();
        assert_eq!(bob.decrypt(&ciphertext).unwrap(), b"hello");
    }

    #[test]
    fn restores_local_commit_and_replaces_it_with_the_accepted_peer_commit() {
        let mut alice = Device::new("alice").unwrap();
        let mut bob = Device::new("bob").unwrap();
        let initial = alice.create_group(&bob.key_package().unwrap()).unwrap();
        bob.join(&alice.apply_commit(&initial).unwrap()).unwrap();

        alice.create_commit().unwrap();
        let accepted = bob.create_commit().unwrap();
        let mut alice = Device::restore(&alice.snapshot().unwrap()).unwrap();
        let mut bob = Device::restore(&bob.snapshot().unwrap()).unwrap();
        assert_eq!(bob.group.as_ref().unwrap().epoch().as_u64(), 1);

        assert!(bob.apply_commit(&accepted).unwrap().is_empty());
        assert!(alice.apply_commit(&accepted).unwrap().is_empty());
        let mut alice = Device::restore(&alice.snapshot().unwrap()).unwrap();
        assert_eq!(alice.group.as_ref().unwrap().epoch().as_u64(), 2);
        let ciphertext = bob.encrypt(b"new epoch").unwrap();
        assert_eq!(alice.decrypt(&ciphertext).unwrap(), b"new epoch");
        alice.create_commit().unwrap();
    }

    fn pair() -> (Device, Device) {
        let mut alice = Device::new("alice").unwrap();
        let mut bob = Device::new("bob").unwrap();
        let initial = alice.create_group(&bob.key_package().unwrap()).unwrap();
        bob.join(&alice.apply_commit(&initial).unwrap()).unwrap();
        (alice, bob)
    }

    fn assert_unreadable(receiver: &mut Device, packet: &[u8]) {
        let before = receiver.snapshot().unwrap();
        assert!(matches!(
            receiver.decrypt_application(packet, Some(u64::MAX)),
            Err(ApplicationFailure::Unreadable(_))
        ));
        assert!(receiver.snapshot().unwrap() == before);
    }

    #[test]
    fn late_messages_are_unreadable_after_one_or_more_commits() {
        let (mut alice, mut bob) = pair();
        let late = bob.encrypt(&[1]).unwrap();
        for _ in 0..2 {
            let commit = alice.create_commit().unwrap();
            alice.apply_commit(&commit).unwrap();
            bob.apply_commit(&commit).unwrap();
            assert_unreadable(&mut alice, &late);
        }
    }

    #[test]
    fn failed_authentication_keeps_the_committed_snapshot() {
        let (mut alice, mut bob) = pair();
        let original = bob.encrypt(&[1]).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_unreadable(&mut alice, &damaged);
        let mut restored = Device::restore(&alice.snapshot().unwrap()).unwrap();
        assert!(restored.decrypt_received(&original, 0).unwrap().is_some());
    }

    #[test]
    fn a_reused_generation_is_unreadable() {
        let (mut alice, mut bob) = pair();
        let packet = bob.encrypt(&[1]).unwrap();
        assert!(alice.decrypt_received(&packet, 0).unwrap().is_some());
        assert_unreadable(&mut alice, &packet);
    }

    #[test]
    fn a_different_group_at_the_same_epoch_is_unreadable() {
        let (mut alice, _) = pair();
        let (_, mut other) = pair();
        assert_unreadable(&mut alice, &other.encrypt(&[1]).unwrap());
    }

    #[test]
    fn invalid_authentication_and_sender_errors_are_unreadable() {
        for error in [
            ValidationError::InvalidSignature,
            ValidationError::UnknownMember,
            ValidationError::CannotDecryptOwnMessage,
            ValidationError::MissingMembershipTag,
            ValidationError::InvalidMembershipTag,
            ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(
                SecretTreeError::IndexOutOfBounds,
            )),
            ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(
                SecretTreeError::RatchetTooLong,
            )),
        ] {
            assert!(matches!(
                classify_application_error::<()>(ProcessMessageError::ValidationError(error)),
                ApplicationFailure::Unreadable(_)
            ));
        }
    }

    #[test]
    fn own_leaf_keeps_the_snapshot_and_allows_the_next_delivery() {
        let (mut alice, mut bob) = pair();
        let own = alice.encrypt(&[1]).unwrap();
        assert_unreadable(&mut alice, &own);
        let next = bob.encrypt(&[2]).unwrap();
        assert!(alice.decrypt_received(&next, 0).unwrap() == Some(vec![2]));
    }

    #[test]
    fn missing_state_storage_and_internal_failures_are_retryable() {
        let mut device = Device::new("alice").unwrap();
        assert!(matches!(
            device.decrypt_application(&[0], Some(u64::MAX)),
            Err(ApplicationFailure::Retry(_))
        ));
        for error in [
            ProcessMessageError::StorageError(()),
            ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
                MessageDecryptionError::SecretTreeError(SecretTreeError::LibraryError),
            )),
        ] {
            assert!(matches!(
                classify_application_error(error),
                ApplicationFailure::Retry(_)
            ));
        }
    }

    #[test]
    fn a_claim_beyond_the_sequencer_bound_is_unreadable_once_the_group_reaches_it() {
        let (mut alice, mut bob) = pair();
        // Both are at epoch 1. Bob moves to epoch 2 without the sequencer
        // accepting it, then sends.
        let unaccepted = bob.create_commit().unwrap();
        bob.apply_commit(&unaccepted).unwrap();
        let claim = bob.encrypt(b"from an unaccepted epoch").unwrap();

        // The bound says a newer epoch exists: keep the delivery for a retry.
        let before = alice.snapshot().unwrap();
        assert!(matches!(
            alice.decrypt_application(&claim, Some(2)),
            Err(ApplicationFailure::Retry(_))
        ));
        // Alice is already at the bound: nothing newer was ever accepted.
        assert_eq!(alice.decrypt_received(&claim, 1).unwrap(), None);
        assert!(alice.snapshot().unwrap() == before);
        let next = bob.encrypt(b"later").unwrap();
        assert_eq!(alice.decrypt_received(&next, 1).unwrap(), None);
    }

    #[test]
    fn receive_rejects_malformed_packets_but_can_retry_after_an_epoch_update() {
        let (mut alice, mut bob) = pair();
        assert_unreadable(&mut alice, &[0]);

        let accepted = bob.create_commit().unwrap();
        bob.apply_commit(&accepted).unwrap();
        assert_eq!(alice.decrypt_received(&accepted, 1).unwrap(), None);

        let next = bob.encrypt(b"new epoch").unwrap();
        let before = alice.snapshot().unwrap();
        assert!(matches!(
            alice.decrypt_application(&next, Some(2)),
            Err(ApplicationFailure::Retry(_))
        ));
        assert!(alice.snapshot().unwrap() == before);
        alice.apply_commit(&accepted).unwrap();
        assert_eq!(
            alice.decrypt_received(&next, 2).unwrap(),
            Some(b"new epoch".to_vec())
        );
    }
}
