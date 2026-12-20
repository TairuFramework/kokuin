use std::{
    fmt,
    hash::{Hash, Hasher},
};

use crate::{CryptoError, composite, ed25519, p256};

pub type VerifyFn = fn(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool;
pub type SignFn = fn(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Classical,
    PostQuantum,
    Hybrid,
}
pub struct SignatureDescriptor {
    pub security: Security,
    pub jose: &'static str,
    pub multicodec: &'static [u8],
    pub private_key_length: usize,
    pub did_key_length: usize,
    pub verify_key_lengths: &'static [usize],
    pub signature_length: usize,
    pub max_encoded_key: usize,
    pub abi_id: u32,
    pub verify: VerifyFn,
    pub sign: Option<SignFn>,
}

static ED25519: SignatureDescriptor = SignatureDescriptor {
    security: Security::Classical,
    jose: "EdDSA",
    multicodec: &[0xed, 0x01],
    private_key_length: 32,
    did_key_length: 32,
    verify_key_lengths: &[32],
    signature_length: 64,
    max_encoded_key: 64,
    abi_id: 1,
    verify: ed25519::verify,
    sign: Some(|seed, message| ed25519::sign_ed25519(seed, message).map(|s| s.to_vec())),
};

static ES256: SignatureDescriptor = SignatureDescriptor {
    security: Security::Classical,
    jose: "ES256",
    multicodec: &[0x80, 0x24],
    private_key_length: 32,
    did_key_length: 33,
    verify_key_lengths: &[33, 65],
    signature_length: 64,
    max_encoded_key: 64,
    abi_id: 2,
    verify: p256::verify,
    sign: None,
};

static COMPOSITE: SignatureDescriptor = SignatureDescriptor {
    security: Security::Hybrid,
    jose: "ML-DSA-65-Ed25519",
    multicodec: &[0x82, 0x80, 0xc0, 0x01],
    private_key_length: 64,
    did_key_length: 1984,
    verify_key_lengths: &[1984],
    signature_length: 3373,
    max_encoded_key: 2716,
    abi_id: 3,
    verify: composite::verify,
    sign: Some(|seed, message| {
        let seed = seed.try_into().map_err(|_| CryptoError::InvalidSeed)?;
        Ok(composite::sign(seed, message).to_vec())
    }),
};

#[derive(Clone, Copy)]
pub struct Algorithm(&'static SignatureDescriptor);

impl Algorithm {
    pub fn security(self) -> Security {
        SIGNATURE_ALGORITHMS
            .iter()
            .find(|alg| **alg == self)
            .copied()
            .unwrap_or(self)
            .descriptor()
            .security
    }
    pub fn is_classical(self) -> bool {
        self.security() == Security::Classical
    }
    pub fn is_post_quantum(self) -> bool {
        self.security() == Security::PostQuantum
    }
    pub fn is_hybrid(self) -> bool {
        self.security() == Security::Hybrid
    }

    #[allow(non_upper_case_globals)]
    pub const Ed25519: Algorithm = Algorithm::new(&ED25519);
    #[allow(non_upper_case_globals)]
    pub const Es256: Algorithm = Algorithm::new(&ES256);
    #[allow(non_upper_case_globals)]
    pub const Composite: Algorithm = Algorithm::new(&COMPOSITE);

    pub const fn new(descriptor: &'static SignatureDescriptor) -> Self {
        Self(descriptor)
    }

    pub const fn descriptor(self) -> &'static SignatureDescriptor {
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
    pub security: Security,
    pub name: &'static str,
    pub multicodec: &'static [u8],
    pub public_key_length: usize,
    pub max_encoded_key: usize,
}

static X_WING: AgreementDescriptor = AgreementDescriptor {
    security: Security::Hybrid,
    name: "X-Wing",
    multicodec: &[0x81, 0x80, 0xc0, 0x01],
    public_key_length: 1216,
    max_encoded_key: 1668,
};

#[derive(Clone, Copy)]
pub struct AgreementAlgorithm(&'static AgreementDescriptor);

impl AgreementAlgorithm {
    pub fn security(self) -> Security {
        AGREEMENT_ALGORITHMS
            .iter()
            .find(|alg| **alg == self)
            .copied()
            .unwrap_or(self)
            .descriptor()
            .security
    }
    pub fn is_classical(self) -> bool {
        self.security() == Security::Classical
    }
    pub fn is_post_quantum(self) -> bool {
        self.security() == Security::PostQuantum
    }
    pub fn is_hybrid(self) -> bool {
        self.security() == Security::Hybrid
    }

    pub const X_WING: AgreementAlgorithm = AgreementAlgorithm::new(&X_WING);

    pub const fn new(descriptor: &'static AgreementDescriptor) -> Self {
        Self(descriptor)
    }

    pub const fn descriptor(self) -> &'static AgreementDescriptor {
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

pub const SIGNATURE_ALGORITHMS: &[Algorithm] =
    &[Algorithm::Es256, Algorithm::Ed25519, Algorithm::Composite];
pub const AGREEMENT_ALGORITHMS: &[AgreementAlgorithm] = &[AgreementAlgorithm::X_WING];

const fn starts_with(bytes: &[u8], prefix: &[u8]) -> bool {
    if bytes.len() < prefix.len() {
        return false;
    }
    let mut index = 0;
    while index < prefix.len() {
        if bytes[index] != prefix[index] {
            return false;
        }
        index += 1;
    }
    true
}

const _: () = {
    let mut signature = 0;
    while signature < SIGNATURE_ALGORITHMS.len() {
        let codec = SIGNATURE_ALGORITHMS[signature].descriptor().multicodec;
        let mut other = 0;
        while other < signature {
            let previous = SIGNATURE_ALGORITHMS[other].descriptor().multicodec;
            assert!(
                !starts_with(codec, previous) && !starts_with(previous, codec),
                "Overlapping multicodec prefix"
            );
            other += 1;
        }
        other = 0;
        while other < AGREEMENT_ALGORITHMS.len() {
            let previous = AGREEMENT_ALGORITHMS[other].descriptor().multicodec;
            assert!(
                !starts_with(codec, previous) && !starts_with(previous, codec),
                "Overlapping multicodec prefix"
            );
            other += 1;
        }
        signature += 1;
    }

    let mut index = 0;
    while index < AGREEMENT_ALGORITHMS.len() {
        let descriptor = AGREEMENT_ALGORITHMS[index].descriptor();
        let mut previous = 0;
        while previous < index {
            let other = AGREEMENT_ALGORITHMS[previous].descriptor();
            assert!(
                !starts_with(descriptor.name.as_bytes(), other.name.as_bytes())
                    || descriptor.name.len() != other.name.len(),
                "Duplicate algorithm name"
            );
            assert!(
                !starts_with(descriptor.multicodec, other.multicodec)
                    && !starts_with(other.multicodec, descriptor.multicodec),
                "Overlapping multicodec prefix"
            );
            previous += 1;
        }
        index += 1;
    }
};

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
    if seed.len() != algorithm.descriptor().private_key_length {
        return Err(CryptoError::InvalidSeed);
    }
    sign(seed, message)
}
