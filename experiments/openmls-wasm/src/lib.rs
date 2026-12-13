use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use wasm_bindgen::prelude::*;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[wasm_bindgen]
pub struct Device {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

#[wasm_bindgen]
impl Device {
    #[wasm_bindgen(constructor)]
    pub fn new(label: &str) -> Result<Device, JsError> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm())
            .map_err(|_| JsError::new("could not generate device signing key"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(label.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
            group: None,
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
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential.clone(),
        )
        .map_err(|_| JsError::new("could not initialize group"))?;
        let (_, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[peer])
            .map_err(|_| JsError::new("could not add peer"))?;
        let packet = encode(&welcome)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| JsError::new("could not apply initial membership commit"))?;
        self.group = Some(group);
        Ok(packet)
    }

    pub fn join(&mut self, packet: &[u8]) -> Result<(), JsError> {
        require_idle(self.group.is_none())?;
        let MlsMessageBodyIn::Welcome(welcome) = decode(packet)?.extract() else {
            return Err(JsError::new("expected a Welcome packet"));
        };
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .and_then(|staged| staged.into_group(&self.provider))
            .map_err(|_| JsError::new("could not join group"))?;
        self.group = Some(group);
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let packet = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|_| JsError::new("could not encrypt message"))?;
        encode(&packet)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>, JsError> {
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let message = protocol_message(packet, ContentType::Application)?;
        let content = group
            .process_message(&self.provider, message)
            .map_err(|_| JsError::new("could not decrypt message"))?
            .into_content();
        match content {
            ProcessedMessageContent::ApplicationMessage(message) => Ok(message.into_bytes()),
            _ => Err(JsError::new("expected an application message")),
        }
    }

    pub fn create_commit(&mut self) -> Result<Vec<u8>, JsError> {
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let (message, _, _) = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(|_| JsError::new("could not create commit"))?
            .into_contents();
        let packet = encode(&message)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| JsError::new("could not apply local commit"))?;
        Ok(packet)
    }

    pub fn apply_commit(&mut self, packet: &[u8]) -> Result<(), JsError> {
        let group = self.group.as_mut().ok_or_else(no_group)?;
        let message = protocol_message(packet, ContentType::Commit)?;
        let content = group
            .process_message(&self.provider, message)
            .map_err(|_| JsError::new("could not process commit"))?
            .into_content();
        let ProcessedMessageContent::StagedCommitMessage(commit) = content else {
            return Err(JsError::new("expected a commit"));
        };
        group
            .merge_staged_commit(&self.provider, *commit)
            .map_err(|_| JsError::new("could not apply peer commit"))
    }

    pub fn epoch(&self) -> Result<u64, JsError> {
        Ok(self.group.as_ref().ok_or_else(no_group)?.epoch().as_u64())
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

fn decode(packet: &[u8]) -> Result<MlsMessageIn, JsError> {
    MlsMessageIn::tls_deserialize_exact(packet).map_err(|_| JsError::new("invalid MLS message"))
}

fn protocol_message(packet: &[u8], expected: ContentType) -> Result<ProtocolMessage, JsError> {
    let message = decode(packet)?
        .try_into_protocol_message()
        .map_err(|_| JsError::new("expected an MLS protocol message"))?;
    if message.content_type() != expected {
        return Err(JsError::new("unexpected MLS content type"));
    }
    Ok(message)
}
