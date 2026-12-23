use crate::DID_SIGNING_ALGORITHMS;

pub use kokuin_crypto::max_encoded_key;

use crate::multibase::{base58_decode, js_length};
use crate::{SignatureAlgorithm, TokenError};

pub fn codec(algorithm: SignatureAlgorithm) -> &'static [u8] {
    algorithm.descriptor().multicodec
}

fn expected_key_size(algorithm: SignatureAlgorithm) -> usize {
    algorithm.descriptor().did_key_length
}

pub fn algorithm_and_public_key(bytes: &[u8]) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    algorithm_and_public_key_in(DID_SIGNING_ALGORITHMS, bytes)
}

pub fn algorithm_and_public_key_in(
    table: &[SignatureAlgorithm],
    bytes: &[u8],
) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    kokuin_crypto::split_multicodec(table, bytes).map(|(algorithm, key)| (algorithm, key.to_vec()))
}

pub fn encode(algorithm: SignatureAlgorithm, public_key: &[u8]) -> Result<String, TokenError> {
    let Some(classical) = DID_SIGNING_ALGORITHMS
        .iter()
        .find(|classical| **classical == algorithm)
    else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Unsupported DID signature codec",
        ));
    };
    Ok(format!(
        "{}{}",
        crate::KEY_DID_PREFIX,
        crate::encode_public_key(crate::KeyAlgorithm::Signature(*classical), public_key)?
    ))
}

pub fn decode(did: &str) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    decode_in(DID_SIGNING_ALGORITHMS, did)
}

pub fn decode_in(
    table: &[SignatureAlgorithm],
    did: &str,
) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    let Some(encoded) = did
        .strip_prefix(crate::KEY_DID_PREFIX)
        .and_then(|key| key.strip_prefix('z'))
    else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Invalid DID format",
        ));
    };
    if js_length(encoded) > max_encoded_key(table).min(max_encoded_key(DID_SIGNING_ALGORITHMS)) {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Invalid DID format: key too large",
        ));
    }
    let bytes = base58_decode(encoded)?;
    let Some((algorithm, public_key)) = algorithm_and_public_key(&bytes) else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Unsupported DID signature codec",
        ));
    };
    let Some(supplied) = table.iter().find(|supplied| **supplied == algorithm) else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Unsupported DID signature codec",
        ));
    };
    if js_length(encoded)
        > algorithm
            .descriptor()
            .max_encoded_key
            .min(supplied.descriptor().max_encoded_key)
    {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Invalid DID format: key too large",
        ));
    }
    if public_key.len() != expected_key_size(algorithm) {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Invalid public key size",
        ));
    }
    Ok((algorithm, public_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_identifiers() {
        assert_eq!(65, max_encoded_key(DID_SIGNING_ALGORITHMS) + 1);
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
        let unknown = format!(
            "did:key:z{}",
            crate::multibase::base58_encode(&[0xec, 0x01, 1, 2]).unwrap()
        );
        assert_eq!(error(&unknown), "Unsupported DID signature codec");
        assert_eq!(
            encode(
                SignatureAlgorithm::Ed25519,
                &vec![1; crate::peer4::DEFAULT_MAX_DOC_SIZE + 1]
            ),
            Err(TokenError::invalid("invalid length"))
        );
    }
}
