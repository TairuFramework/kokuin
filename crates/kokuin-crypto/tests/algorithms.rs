use std::collections::HashSet;

use kokuin_crypto::{
    AGREEMENT_ALGORITHMS, AgreementAlgorithm, Algorithm, CryptoError, SIGNATURE_ALGORITHMS,
    SignatureDescriptor, from_abi_id, hash_blake3, max_encoded_key, parse_jose, sign, sign_ed25519,
    split_multicodec, verify,
};
use serde_json::{Value, json};

fn test_verify(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool {
    let input = [public_key, message].concat();
    signature == hash_blake3(&input, 96).unwrap()
}

static TEST_BLAKE3: SignatureDescriptor = SignatureDescriptor {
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

#[test]
fn shipped_tables_match_the_golden_file() {
    let golden: Value = serde_json::from_str(include_str!(
        "../../../packages/crypto/test/golden/algorithms.json"
    ))
    .unwrap();
    let signature: Vec<Value> = SIGNATURE_ALGORITHMS
        .iter()
        .map(|algorithm| {
            let d = algorithm.descriptor();
            json!({
                "jose": d.jose, "multicodec": hex::encode(d.multicodec),
                "private_key_length": d.private_key_length, "did_key_length": d.did_key_length, "verify_key_lengths": d.verify_key_lengths,
                "signature_length": d.signature_length, "max_encoded_key": d.max_encoded_key,
                "abi_id": d.abi_id
            })
        })
        .collect();
    let agreement: Vec<Value> = AGREEMENT_ALGORITHMS
        .iter()
        .map(|algorithm| {
            let d = algorithm.descriptor();
            json!({"name": d.name, "multicodec": hex::encode(d.multicodec),
            "public_key_length": d.public_key_length, "max_encoded_key": d.max_encoded_key})
        })
        .collect();
    assert_eq!(
        json!({"signature": signature, "agreement": agreement}),
        golden
    );
    let agreement = AgreementAlgorithm::new(AgreementAlgorithm::X_WING.descriptor());
    assert_eq!(agreement.as_str(), "X-Wing");
}

#[test]
fn no_codec_is_a_prefix_of_another() {
    let codecs: Vec<&[u8]> = SIGNATURE_ALGORITHMS
        .iter()
        .map(|a| a.descriptor().multicodec)
        .chain(
            AGREEMENT_ALGORITHMS
                .iter()
                .map(|a| a.descriptor().multicodec),
        )
        .chain([TEST_BLAKE3.multicodec])
        .collect();
    for (index, codec) in codecs.iter().enumerate() {
        for (other_index, other) in codecs.iter().enumerate() {
            if index != other_index {
                assert!(!other.starts_with(codec));
            }
        }
    }
}

#[test]
fn rejects_lengths_the_descriptor_does_not_list() {
    let seed = [7; 32];
    let message = b"descriptor lengths";
    let public_key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let signature = sign_ed25519(&seed, message).unwrap();
    assert!(verify(Algorithm::Ed25519, &signature, message, &public_key));
    for length in [63, 65, 96] {
        let mut altered = signature.to_vec();
        altered.resize(length, 0);
        assert!(!verify(Algorithm::Ed25519, &altered, message, &public_key));
    }
    for length in [31, 33] {
        let mut altered = public_key.to_vec();
        altered.resize(length, 0);
        assert!(!verify(Algorithm::Ed25519, &signature, message, &altered));
    }
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../packages/crypto-conformance/vectors/corpus.json"
    ))
    .unwrap();
    let vector = vectors["verify"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["alg"] == "ES256" && v["valid"] == true)
        .unwrap();
    let key = hex::decode(vector["publicKey"].as_str().unwrap()).unwrap();
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key).unwrap();
    let uncompressed = key.to_sec1_point(false);
    let signature = hex::decode(vector["signature"].as_str().unwrap()).unwrap();
    let message = hex::decode(vector["message"].as_str().unwrap()).unwrap();
    assert_eq!(uncompressed.as_bytes().len(), 65);
    assert!(verify(
        Algorithm::Es256,
        &signature,
        &message,
        uncompressed.as_bytes()
    ));
    assert!(!verify(
        Algorithm::Es256,
        &signature,
        &message,
        &uncompressed.as_bytes()[1..]
    ));
}

#[test]
fn registers_an_algorithm_from_a_test_descriptor() {
    let test = Algorithm::new(&TEST_BLAKE3);
    let table = [
        Algorithm::Es256,
        Algorithm::Ed25519,
        Algorithm::Composite,
        test,
    ];
    let key = hash_blake3(b"test seed", 48).unwrap();
    let message = b"test message";
    let signature = hash_blake3(&[key.as_slice(), message].concat(), 96).unwrap();
    let encoded = [TEST_BLAKE3.multicodec, &key].concat();
    assert_eq!(
        split_multicodec(&table, &encoded),
        Some((test, key.as_slice()))
    );
    assert_eq!(split_multicodec(SIGNATURE_ALGORITHMS, &encoded), None);
    assert!(verify(test, &signature, message, &key));
    assert!(!verify(test, &signature[..95], message, &key));
    assert!(!verify(test, &signature, b"changed", &key));
    let short_key = &key[..47];
    let short_key_signature = hash_blake3(&[short_key, message].concat(), 96).unwrap();
    assert!(!verify(test, &short_key_signature, message, short_key));
    assert_eq!(
        max_encoded_key(&table),
        max_encoded_key(SIGNATURE_ALGORITHMS)
    );
    assert_eq!(max_encoded_key(SIGNATURE_ALGORITHMS), 2716);
    assert_eq!(max_encoded_key(&[]), 0);
    assert_eq!(
        from_abi_id(SIGNATURE_ALGORITHMS, 1),
        Some(Algorithm::Ed25519)
    );
    assert_eq!(from_abi_id(SIGNATURE_ALGORITHMS, 2), Some(Algorithm::Es256));
    assert_eq!(
        from_abi_id(SIGNATURE_ALGORITHMS, 3),
        Some(Algorithm::Composite)
    );
    assert_eq!(from_abi_id(&table, 0x7f00), Some(test));
    assert_eq!(parse_jose(&table, "X-TEST-BLAKE3"), Some(test));
    assert_eq!(parse_jose(SIGNATURE_ALGORITHMS, "X-TEST-BLAKE3"), None);
    for algorithm in SIGNATURE_ALGORITHMS {
        assert_eq!(
            parse_jose(SIGNATURE_ALGORITHMS, algorithm.as_str()),
            Some(*algorithm)
        );
    }
    assert_eq!(parse_jose(&table, "eddsa"), None);
    for bytes in [&[][..], &[0x80], &[0xff]] {
        assert_eq!(split_multicodec(&table, bytes), None);
    }
}

#[test]
fn signs_only_where_the_descriptor_signs() {
    let seed = [9; 32];
    let message = b"signing";
    assert_eq!(
        sign(Algorithm::Es256, &seed, message),
        Err(CryptoError::UnsupportedAlgorithm)
    );
    assert_eq!(
        sign(Algorithm::Ed25519, &seed, message).unwrap(),
        sign_ed25519(&seed, message).unwrap()
    );
    assert_eq!(
        sign(Algorithm::Ed25519, &seed[..31], message),
        Err(CryptoError::InvalidSeed)
    );
}

#[test]
fn algorithm_identity_uses_jose() {
    static SAME_JOSE: SignatureDescriptor = SignatureDescriptor {
        abi_id: 123,
        ..TEST_BLAKE3
    };
    let first = Algorithm::new(&TEST_BLAKE3);
    let second = Algorithm::new(&SAME_JOSE);
    assert_eq!(first, second);
    assert_ne!(first, Algorithm::Ed25519);
    assert_eq!(HashSet::from([first, second]).len(), 1);
    assert_eq!(format!("{first:?}"), "X-TEST-BLAKE3");
}

#[test]
fn x_wing_descriptor_round_trips() {
    let algorithm = AgreementAlgorithm::X_WING;
    let descriptor = algorithm.descriptor();
    let (_, public_key) = kokuin_crypto::xwing::xwing_derive_key_pair(&[0; 32]).unwrap();
    assert_eq!(algorithm.as_str(), "X-Wing");
    assert_eq!(descriptor.multicodec, &[0x81, 0x80, 0xc0, 0x01]);
    assert_eq!(descriptor.public_key_length, 1216);
    assert_eq!(descriptor.max_encoded_key, 1668);
    let encoded = [descriptor.multicodec, public_key.as_slice()].concat();
    let decoded = AGREEMENT_ALGORITHMS.iter().find_map(|algorithm| {
        let descriptor = algorithm.descriptor();
        encoded
            .strip_prefix(descriptor.multicodec)
            .filter(|key| key.len() == descriptor.public_key_length)
            .map(|key| (*algorithm, key))
    });
    assert_eq!(decoded, Some((algorithm, public_key.as_slice())));
}

#[test]
fn x_wing_prefix_does_not_overlap() {
    let prefix = AgreementAlgorithm::X_WING.descriptor().multicodec;
    for other in [&[0xec, 0x01][..], &[0xed, 0x01], &[0x80, 0x24]] {
        assert!(!prefix.starts_with(other));
        assert!(!other.starts_with(prefix));
    }
}

#[test]
fn rejects_former_x25519_agreement_multicodec() {
    let encoded = [&[0xec, 0x01][..], &[0; 32]].concat();
    assert!(!AGREEMENT_ALGORITHMS.iter().any(|algorithm| {
        let descriptor = algorithm.descriptor();
        encoded
            .strip_prefix(descriptor.multicodec)
            .is_some_and(|key| key.len() == descriptor.public_key_length)
    }));
    assert_eq!(split_multicodec(SIGNATURE_ALGORITHMS, &encoded), None);
}

#[test]
fn composite_is_registered_with_abi_three() {
    let algorithm = parse_jose(SIGNATURE_ALGORITHMS, "ML-DSA-65-Ed25519").unwrap();
    assert_eq!(algorithm.descriptor().abi_id, 3);
    assert_eq!(algorithm.descriptor().did_key_length, 1984);
    assert_eq!(algorithm.descriptor().signature_length, 3373);
}

#[test]
fn security_classes() {
    for alg in [Algorithm::Es256, Algorithm::Ed25519, Algorithm::Composite] {
        assert_eq!(alg.is_classical(), alg != Algorithm::Composite);
        assert_eq!(alg.is_hybrid(), alg == Algorithm::Composite);
        assert!(!alg.is_post_quantum());
    }
    let alg = AgreementAlgorithm::X_WING;
    assert!(alg.is_hybrid());
    assert!(!alg.is_classical());
    assert!(!alg.is_post_quantum());
    static SHADOW: SignatureDescriptor = SignatureDescriptor {
        jose: "ES256",
        security: kokuin_crypto::Security::Hybrid,
        ..TEST_BLAKE3
    };
    assert!(Algorithm::new(&SHADOW).is_classical());
    static PQ: SignatureDescriptor = SignatureDescriptor {
        security: kokuin_crypto::Security::PostQuantum,
        ..TEST_BLAKE3
    };
    assert!(Algorithm::new(&PQ).is_post_quantum());
}
