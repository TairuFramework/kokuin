//! Multicodec-tagged keys, as `packages/controller/src/keys.ts`.

use kokuin_crypto::{AgreementAlgorithm, Algorithm};
use kokuin_token::multibase;

use crate::policy::{CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Signature(Algorithm),
    Agreement(AgreementAlgorithm),
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signature(algorithm) => algorithm.as_str(),
            Self::Agreement(algorithm) => algorithm.as_str(),
        }
    }

    fn codec(self) -> &'static [u8] {
        match self {
            Self::Signature(algorithm) => algorithm.descriptor().multicodec,
            Self::Agreement(algorithm) => algorithm.descriptor().multicodec,
        }
    }

    fn key_length(self) -> usize {
        match self {
            Self::Signature(algorithm) => algorithm.descriptor().did_key_length,
            Self::Agreement(algorithm) => algorithm.descriptor().public_key_length,
        }
    }
}

/// Tag and multibase-encode a public key (`encodeKey`).
pub fn encode_key(alg: KeyAlgorithm, public_key: &[u8]) -> String {
    let mut bytes = alg.codec().to_vec();
    bytes.extend_from_slice(public_key);
    multibase::encode(&bytes).unwrap_or_default()
}

/// Decode a tagged key; any malformed, unknown-codec or wrong-length value yields `None`
/// (`tryDecodeKey`).
pub fn try_decode_key(value: &str) -> Option<(KeyAlgorithm, Vec<u8>)> {
    try_decode_key_in(
        value,
        CONTROLLER_SIGNING_ALGORITHMS,
        CONTROLLER_AGREEMENT_ALGORITHMS,
    )
}

pub fn try_decode_key_in(
    value: &str,
    signing: &[Algorithm],
    agreement: &[AgreementAlgorithm],
) -> Option<(KeyAlgorithm, Vec<u8>)> {
    let max_encoded_key = kokuin_crypto::max_encoded_key(signing).max(
        agreement
            .iter()
            .map(|algorithm| algorithm.descriptor().max_encoded_key)
            .max()
            .unwrap_or(0),
    );
    if value.encode_utf16().count() > max_encoded_key {
        return None;
    }
    let bytes = multibase::decode(value).ok()?;
    for alg in signing
        .iter()
        .copied()
        .map(KeyAlgorithm::Signature)
        .chain(agreement.iter().copied().map(KeyAlgorithm::Agreement))
    {
        let codec = alg.codec();
        if bytes.starts_with(codec) {
            let public_key = &bytes[codec.len()..];
            return (public_key.len() == alg.key_length()).then(|| (alg, public_key.to_vec()));
        }
    }
    None
}

/// [`try_decode_key`], failing with the TS message (`decodeKey`).
pub(crate) fn decode_key(value: &str) -> Result<(KeyAlgorithm, Vec<u8>), String> {
    try_decode_key(value).ok_or_else(|| format!("Unrecognised key encoding: {value}"))
}
