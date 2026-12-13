use ed25519_dalek::{Signature, VerifyingKey};
use sovra_ports::DeviceSignatureVerifier;

#[derive(Debug, Default)]
pub struct Ed25519Verifier;

impl DeviceSignatureVerifier for Ed25519Verifier {
    fn verify(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        VerifyingKey::from_bytes(public_key).is_ok_and(|public_key| {
            public_key
                .verify_strict(message, &Signature::from_bytes(signature))
                .is_ok()
        })
    }
}
