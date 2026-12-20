#[derive(Debug, PartialEq)]
pub enum CryptoError {
    InvalidSeed,
    InvalidOutputLength,
    InvalidPublicKey,
    InvalidRandomness,
    InvalidEncapsulation,
    UnsupportedAlgorithm,
}

pub use algorithm::{
    AGREEMENT_ALGORITHMS, AgreementAlgorithm, AgreementDescriptor, Algorithm, SIGNATURE_ALGORITHMS,
    Security, SignFn, SignatureDescriptor, VerifyFn, from_abi_id, max_encoded_key, parse_jose,
    sign, split_multicodec,
};
pub use ed25519::sign_ed25519;
pub use hash::hash_blake3;

pub fn verify(algorithm: Algorithm, signature: &[u8], message: &[u8], public_key: &[u8]) -> bool {
    let descriptor = algorithm.descriptor();
    signature.len() == descriptor.signature_length
        && descriptor.verify_key_lengths.contains(&public_key.len())
        && (descriptor.verify)(signature, message, public_key)
}
pub mod composite;
pub mod xwing;

mod algorithm;
mod ed25519;
mod hash;
mod p256;
