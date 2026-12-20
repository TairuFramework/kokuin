use crate::{TokenError, multibase};
use kokuin_crypto::{AgreementAlgorithm, Algorithm};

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

    pub fn codec(self) -> &'static [u8] {
        match self {
            Self::Signature(algorithm) => algorithm.descriptor().multicodec,
            Self::Agreement(algorithm) => algorithm.descriptor().multicodec,
        }
    }

    pub fn key_length(self) -> usize {
        match self {
            Self::Signature(algorithm) => algorithm.descriptor().did_key_length,
            Self::Agreement(algorithm) => algorithm.descriptor().public_key_length,
        }
    }
}

pub fn encode_public_key(alg: KeyAlgorithm, public_key: &[u8]) -> Result<String, TokenError> {
    let mut bytes = alg.codec().to_vec();
    bytes.extend_from_slice(public_key);
    multibase::encode(&bytes)
}
