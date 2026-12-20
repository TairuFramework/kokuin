use kokuin_crypto::{Algorithm, SignatureDescriptor, hash_blake3};
use kokuin_token::{SignError, SignatureAlgorithm, TokenSigner};

fn test_verify(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool {
    signature == hash_blake3(&[public_key, message].concat(), 96).unwrap()
}

pub static TEST_BLAKE3: SignatureDescriptor = SignatureDescriptor {
    security: kokuin_crypto::Security::Classical,
    jose: "X-TEST-BLAKE3",
    multicodec: &[0x80, 0x80, 0xc0, 0x01],
    private_key_length: 32,
    did_key_length: 48,
    verify_key_lengths: &[48],
    signature_length: 96,
    max_encoded_key: 80,
    abi_id: 0x7f00,
    verify: test_verify,
    sign: None,
};

pub const TEST: Algorithm = Algorithm::new(&TEST_BLAKE3);

pub struct TestSigner {
    id: String,
    pub public_key: Vec<u8>,
}

impl TestSigner {
    pub fn new(seed: &[u8]) -> Self {
        let public_key = hash_blake3(seed, 48).unwrap();
        Self {
            id: "did:registry:test".into(),
            public_key,
        }
    }
}

impl TokenSigner for TestSigner {
    fn id(&self) -> &str {
        &self.id
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        TEST
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        hash_blake3(&[self.public_key.as_slice(), message].concat(), 96)
            .map_err(|error| SignError(format!("{error:?}")))
    }
}

impl kokuin_token::DIDMethodResolver for TestSigner {
    fn method(&self) -> &str {
        "registry"
    }
    fn resolve(
        &self,
        _: &str,
        _: &kokuin_token::ResolveIssuerHeader,
    ) -> Result<kokuin_token::ResolvedSigningKey, kokuin_token::MethodError> {
        Ok(kokuin_token::ResolvedSigningKey {
            alg: TEST,
            public_key: self.public_key.clone(),
        })
    }
}
