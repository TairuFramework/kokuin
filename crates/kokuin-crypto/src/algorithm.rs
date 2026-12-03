use std::{
    fmt,
    hash::{Hash, Hasher},
};

use crate::{CryptoError, ed25519, p256};

pub type VerifyFn = fn(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool;
pub type SignFn = fn(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError>;

pub struct SignatureDescriptor {
    pub jose: &'static str,
    pub multicodec: &'static [u8],
    pub did_key_length: usize,
    pub verify_key_lengths: &'static [usize],
    pub signature_length: usize,
    pub max_encoded_key: usize,
    pub abi_id: u32,
    pub verify: VerifyFn,
    pub sign: Option<SignFn>,
}

static ED25519: SignatureDescriptor = SignatureDescriptor {
    jose: "EdDSA",
    multicodec: &[0xed, 0x01],
    did_key_length: 32,
    verify_key_lengths: &[32],
    signature_length: 64,
    max_encoded_key: 64,
    abi_id: 1,
    verify: ed25519::verify,
    sign: Some(|seed, message| ed25519::sign_ed25519(seed, message).map(|s| s.to_vec())),
};

static ES256: SignatureDescriptor = SignatureDescriptor {
    jose: "ES256",
    multicodec: &[0x80, 0x24],
    did_key_length: 33,
    verify_key_lengths: &[33, 65],
    signature_length: 64,
    max_encoded_key: 64,
    abi_id: 2,
    verify: p256::verify,
    sign: None,
};

#[derive(Clone, Copy)]
pub struct Algorithm(&'static SignatureDescriptor);

impl Algorithm {
    #[allow(non_upper_case_globals)]
    pub const Ed25519: Algorithm = Algorithm::new(&ED25519);
    #[allow(non_upper_case_globals)]
    pub const Es256: Algorithm = Algorithm::new(&ES256);

    pub const fn new(descriptor: &'static SignatureDescriptor) -> Self {
        Self(descriptor)
    }

    pub fn descriptor(self) -> &'static SignatureDescriptor {
        self.0
    }

    pub fn as_str(self) -> &'static str {
        self.0.jose
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.0.jose == other.0.jose
    }
}

impl Eq for Algorithm {}

impl Hash for Algorithm {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.jose.hash(state);
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.jose)
    }
}

pub struct AgreementDescriptor {
    pub name: &'static str,
    pub multicodec: &'static [u8],
    pub public_key_length: usize,
    pub max_encoded_key: usize,
}

static X25519: AgreementDescriptor = AgreementDescriptor {
    name: "X25519",
    multicodec: &[0xec, 0x01],
    public_key_length: 32,
    max_encoded_key: 64,
};

#[derive(Clone, Copy)]
pub struct AgreementAlgorithm(&'static AgreementDescriptor);

impl AgreementAlgorithm {
    pub const X25519: AgreementAlgorithm = AgreementAlgorithm::new(&X25519);

    pub const fn new(descriptor: &'static AgreementDescriptor) -> Self {
        Self(descriptor)
    }

    pub fn descriptor(self) -> &'static AgreementDescriptor {
        self.0
    }

    pub fn as_str(self) -> &'static str {
        self.0.name
    }
}

impl PartialEq for AgreementAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.0.name == other.0.name
    }
}

impl Eq for AgreementAlgorithm {}

impl Hash for AgreementAlgorithm {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.name.hash(state);
    }
}

impl fmt::Debug for AgreementAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name)
    }
}

// Match TypeScript Object.entries(CODECS) ordering for cross-language table comparisons.
pub const SIGNATURE_ALGORITHMS: &[Algorithm] = &[Algorithm::Es256, Algorithm::Ed25519];
pub const AGREEMENT_ALGORITHMS: &[AgreementAlgorithm] = &[AgreementAlgorithm::X25519];

pub fn parse_jose(table: &[Algorithm], name: &str) -> Option<Algorithm> {
    table
        .iter()
        .copied()
        .find(|algorithm| algorithm.as_str() == name)
}

pub fn split_multicodec<'b>(table: &[Algorithm], bytes: &'b [u8]) -> Option<(Algorithm, &'b [u8])> {
    table.iter().find_map(|algorithm| {
        bytes
            .strip_prefix(algorithm.descriptor().multicodec)
            .map(|key| (*algorithm, key))
    })
}

pub fn from_abi_id(table: &[Algorithm], id: u32) -> Option<Algorithm> {
    table
        .iter()
        .copied()
        .find(|algorithm| algorithm.descriptor().abi_id == id)
}

pub fn max_encoded_key(table: &[Algorithm]) -> usize {
    table
        .iter()
        .map(|algorithm| algorithm.descriptor().max_encoded_key)
        .max()
        .unwrap_or(0)
}

pub fn sign(algorithm: Algorithm, seed: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sign = algorithm
        .descriptor()
        .sign
        .ok_or(CryptoError::UnsupportedAlgorithm)?;
    sign(seed, message)
}
