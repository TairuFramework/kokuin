use kokuin_crypto::{AgreementAlgorithm, Algorithm};
use kokuin_token::multibase;

use crate::policy::CONTROLLER_AGREEMENT_ALGORITHMS;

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

pub fn encode_key(alg: KeyAlgorithm, public_key: &[u8]) -> String {
    let mut bytes = alg.codec().to_vec();
    bytes.extend_from_slice(public_key);
    multibase::encode(&bytes).unwrap_or_default()
}

pub fn try_decode_key(value: &str) -> Option<(KeyAlgorithm, Vec<u8>)> {
    try_decode_key_in(
        value,
        &[Algorithm::Composite, Algorithm::Ed25519],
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

#[cfg(test)]
thread_local! {
    pub(crate) static DECODE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn decode_key(value: &str) -> Result<(KeyAlgorithm, Vec<u8>), String> {
    #[cfg(test)]
    DECODE_CALLS.with(|count| count.set(count.get() + 1));
    try_decode_key(value).ok_or_else(|| format!("Unrecognised key encoding: {value}"))
}
