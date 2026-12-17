//! Public MLS evidence only. A device ID is its 16-byte big-endian value.
use openmls::prelude::{
    tls_codec::Deserialize as _, Ciphersuite, CredentialType, KeyPackageIn, ProtocolVersion,
};
use openmls_rust_crypto::RustCrypto;
use sovra_directory::{Device, DirectoryError, KeyPackage, PackageKind, VerifiedDeviceLog};
use sovra_protocol::DeviceId;

/// For recipients, combine a trusted local history with the MLS proofs. Never
/// trust a root key or a leaf name supplied by the same directory response.
pub fn verify_package(
    log: &VerifiedDeviceLog,
    id: DeviceId,
    package: &KeyPackage,
) -> Result<(), DirectoryError> {
    log.verify_key_package(id, package)?;
    verify_leaf(log.active_device(id).ok_or(DirectoryError)?, package)
}

/// Additional validation after the directory checks the outer signature.
pub fn verify_leaf(device: Device, package: &KeyPackage) -> Result<(), DirectoryError> {
    let kp = KeyPackageIn::tls_deserialize_exact(&package.bytes)
        .map_err(|_| DirectoryError)?
        .validate(&RustCrypto::default(), ProtocolVersion::Mls10)
        .map_err(|_| DirectoryError)?;
    let leaf = kp.leaf_node();
    if kp.ciphersuite() != Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
        || kp.last_resort() != (package.kind == PackageKind::LastResort)
        || leaf.credential().credential_type() != CredentialType::Basic
        || leaf.credential().serialized_content() != device.id.0.to_be_bytes()
        || leaf.signature_key().as_slice() != device.signing_key
    {
        return Err(DirectoryError);
    }
    Ok(())
}
