//! `did:key` encoding, as `getDID`, `getSignatureInfo` and `getAlgorithmAndPublicKey` in
//! `packages/token/src/did.ts`.

use kokuin_crypto::SIGNATURE_ALGORITHMS;

pub use kokuin_crypto::max_encoded_key;

use crate::multibase::{base58_decode, base58_encode, js_length};
use crate::{SignatureAlgorithm, TokenError};

const PREFIX: &str = "did:key:z";

pub fn codec(algorithm: SignatureAlgorithm) -> &'static [u8] {
    algorithm.descriptor().multicodec
}

fn expected_key_size(algorithm: SignatureAlgorithm) -> usize {
    algorithm.descriptor().did_key_length
}

pub fn algorithm_and_public_key(bytes: &[u8]) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    algorithm_and_public_key_in(SIGNATURE_ALGORITHMS, bytes)
}

pub fn algorithm_and_public_key_in(
    table: &[SignatureAlgorithm],
    bytes: &[u8],
) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    kokuin_crypto::split_multicodec(table, bytes).map(|(algorithm, key)| (algorithm, key.to_vec()))
}

/// Encode a public key as a `did:key` identifier (`getDID`).
///
/// A key of any length encodes, as in TS, up to the 2048-byte base58 limit including its codec.
pub fn encode(algorithm: SignatureAlgorithm, public_key: &[u8]) -> Result<String, TokenError> {
    let mut bytes = codec(algorithm).to_vec();
    bytes.extend_from_slice(public_key);
    Ok(format!("{PREFIX}{}", base58_encode(&bytes)?))
}

/// The algorithm and raw public key a `did:key` carries (`getSignatureInfo`).
pub fn decode(did: &str) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    decode_in(SIGNATURE_ALGORITHMS, did)
}

pub fn decode_in(
    table: &[SignatureAlgorithm],
    did: &str,
) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    let Some(encoded) = did.strip_prefix(PREFIX) else {
        return Err(TokenError::invalid("Invalid DID format"));
    };
    // Bound before the O(n^2) base58 decode.
    if js_length(encoded) > max_encoded_key(table) {
        return Err(TokenError::invalid("Invalid DID format: key too large"));
    }
    let bytes = base58_decode(encoded)?;
    let Some((algorithm, public_key)) = algorithm_and_public_key_in(table, &bytes) else {
        return Err(TokenError::invalid("Unsupported DID signature codec"));
    };
    if public_key.len() != expected_key_size(algorithm) {
        return Err(TokenError::invalid("Invalid public key size"));
    }
    Ok((algorithm, public_key))
}

pub(crate) fn has_prefix(did: &str) -> bool {
    did.starts_with(PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_identifiers() {
        assert_eq!(65, max_encoded_key(SIGNATURE_ALGORITHMS) + 1);
        let error = |did: &str| decode(did).unwrap_err().to_string();
        assert_eq!(error("did:key:abc"), "Invalid DID format");
        assert_eq!(
            error(&format!("did:key:z{}", "2".repeat(65))),
            "Invalid DID format: key too large"
        );
        assert_eq!(
            error(&encode(SignatureAlgorithm::Ed25519, &[1; 31]).unwrap()),
            "Invalid public key size"
        );
        let unknown = format!("did:key:z{}", base58_encode(&[0xec, 0x01, 1, 2]).unwrap());
        assert_eq!(error(&unknown), "Unsupported DID signature codec");
        assert_eq!(
            encode(SignatureAlgorithm::Ed25519, &[1; 2047]),
            Err(TokenError::invalid("invalid length"))
        );
    }
}
