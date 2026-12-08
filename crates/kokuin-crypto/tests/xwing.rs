use kokuin_crypto::{
    CryptoError,
    xwing::{xwing_decapsulate, xwing_derive_key_pair, xwing_encapsulate},
};
use serde_json::Value;

fn bytes(vector: &Value, field: &str) -> Vec<u8> {
    hex::decode(vector[field].as_str().unwrap()).unwrap()
}

#[test]
fn official_draft_vectors_match_noble() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/crypto-conformance/vectors/xwing.json"
    ))
    .unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let (secret_key, public_key) = xwing_derive_key_pair(&bytes(vector, "seed")).unwrap();
        assert_eq!(secret_key, bytes(vector, "sk"));
        assert_eq!(public_key, bytes(vector, "pk"));
        let (shared_secret, enc) = xwing_encapsulate(&public_key, &bytes(vector, "eseed")).unwrap();
        assert_eq!(enc, bytes(vector, "ct"));
        assert_eq!(shared_secret, bytes(vector, "ss"));
        assert_eq!(xwing_decapsulate(&secret_key, &enc).unwrap(), shared_secret);
    }
}

#[test]
fn rejects_wrong_lengths() {
    let (secret_key, public_key) = xwing_derive_key_pair(&[0; 32]).unwrap();
    let (_, enc) = xwing_encapsulate(&public_key, &[0; 64]).unwrap();
    for length in [0, 31, 33, 64] {
        assert_eq!(
            xwing_derive_key_pair(&vec![0; length]),
            Err(CryptoError::InvalidSeed)
        );
        assert_eq!(
            xwing_decapsulate(&vec![0; length], &enc),
            Err(CryptoError::InvalidSeed)
        );
    }
    for length in [0, 1215, 1217] {
        assert_eq!(
            xwing_encapsulate(&vec![0; length], &[0; 64]),
            Err(CryptoError::InvalidPublicKey)
        );
    }
    for length in [0, 32, 63, 65] {
        assert_eq!(
            xwing_encapsulate(&public_key, &vec![0; length]),
            Err(CryptoError::InvalidRandomness)
        );
    }
    for length in [0, 1119, 1121] {
        assert_eq!(
            xwing_decapsulate(&secret_key, &vec![0; length]),
            Err(CryptoError::InvalidEncapsulation)
        );
    }
}

#[test]
fn rejects_non_contributory_x25519_inputs() {
    let (secret_key, mut public_key) = xwing_derive_key_pair(&[0; 32]).unwrap();
    let (_, mut enc) = xwing_encapsulate(&public_key, &[0; 64]).unwrap();
    public_key[1184..].fill(0);
    enc[1088..].fill(0);
    assert_eq!(
        xwing_encapsulate(&public_key, &[0; 64]),
        Err(CryptoError::InvalidPublicKey)
    );
    assert_eq!(
        xwing_decapsulate(&secret_key, &enc),
        Err(CryptoError::InvalidEncapsulation)
    );
}

#[test]
fn modified_mlkem_ciphertext_uses_implicit_rejection() {
    let (secret_key, public_key) = xwing_derive_key_pair(&[0; 32]).unwrap();
    let (shared_secret, mut enc) = xwing_encapsulate(&public_key, &[0; 64]).unwrap();
    enc[0] ^= 1;
    let rejected = xwing_decapsulate(&secret_key, &enc).unwrap();
    assert_eq!(rejected.len(), 32);
    assert_ne!(rejected, shared_secret);
}
