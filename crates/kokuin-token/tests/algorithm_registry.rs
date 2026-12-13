#[path = "support/test_algorithm.rs"]
mod test_algorithm;

use std::collections::HashSet;

use kokuin_crypto::{AgreementAlgorithm, AgreementDescriptor, Algorithm, SIGNATURE_ALGORITHMS};
use kokuin_token::{
    ResolveIssuerHeader, ResolveIssuerParams, VerifyOptions, did_key, multibase, peer4,
    resolve_issuer, sign_token, stringify_token, verify_token,
};
use serde_json::{Map, json};
use sozai_codec::base64url;
use test_algorithm::{TEST, TestSigner};

fn table() -> Vec<Algorithm> {
    SIGNATURE_ALGORITHMS
        .iter()
        .copied()
        .filter(|alg| *alg != Algorithm::Composite)
        .chain([TEST])
        .collect()
}

#[test]
fn verifies_a_token_from_an_algorithm_in_the_test_table() {
    let signer = TestSigner::new(b"test seed");
    let signed = sign_token(&signer, Map::new(), Map::new()).unwrap();
    assert_eq!(signed.header["alg"], "X-TEST-BLAKE3");
    let token = stringify_token(&signed).unwrap();
    let table = table();
    let verified = verify_token(
        &token,
        &VerifyOptions {
            algorithms: Some(&table),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(verified.alg, TEST);
    assert_eq!(verified.public_key, signer.public_key);
}

#[test]
fn refuses_the_test_algorithm_under_the_shipped_table() {
    let signer = TestSigner::new(b"test seed");
    let signed = sign_token(&signer, Map::new(), Map::new()).unwrap();
    let token = stringify_token(&signed).unwrap();
    assert_eq!(
        verify_token(&token, &VerifyOptions::default())
            .unwrap_err()
            .to_string(),
        "Unsupported signature algorithm"
    );
}

#[test]
fn caps_encoded_keys_at_the_table_maximum() {
    let table = table();
    assert_eq!(
        did_key::max_encoded_key(kokuin_token::DID_SIGNING_ALGORITHMS),
        64
    );
    assert_eq!(did_key::max_encoded_key(&table), 80);
    for (algorithms, length) in [
        (kokuin_token::DID_SIGNING_ALGORITHMS, 65),
        (table.as_slice(), 81),
    ] {
        assert_eq!(
            did_key::decode_in(algorithms, &format!("did:key:z{}", "2".repeat(length)))
                .unwrap_err()
                .to_string(),
            "Invalid DID format: key too large"
        );
    }
    let signer = TestSigner::new(b"test seed");
    let did = did_key::encode(TEST, &signer.public_key).unwrap();
    assert_eq!(did.strip_prefix("did:key:").unwrap().len(), 72);
    assert_eq!(
        did_key::decode_in(&table, &did).unwrap(),
        (TEST, signer.public_key.clone())
    );
    let bytes = [TEST.descriptor().multicodec, &signer.public_key].concat();
    let encoded = multibase::encode(&bytes).unwrap();
    let doc = json!({
        "verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": encoded}],
        "authentication": ["#key"]
    });
    let forms = peer4::encode(&doc).unwrap();
    let header = ResolveIssuerHeader::default();
    let params = ResolveIssuerParams {
        algorithms: Some(&table),
        ..ResolveIssuerParams::default()
    };
    let resolved = resolve_issuer(&forms.long_form, &header, &params).unwrap();
    assert_eq!(resolved.alg, TEST);
    assert_eq!(resolved.public_key, signer.public_key);
    assert_eq!(
        resolve_issuer(&forms.long_form, &header, &ResolveIssuerParams::default())
            .unwrap_err()
            .to_string(),
        "Invalid verification method: key too large"
    );
    let short_key = &signer.public_key[..32];
    let short_bytes = [TEST.descriptor().multicodec, short_key].concat();
    let short_doc = json!({
        "verificationMethod": [{
            "id": "#key", "type": "Multikey",
            "publicKeyMultibase": multibase::encode(&short_bytes).unwrap()
        }],
        "authentication": ["#key"]
    });
    let short_forms = peer4::encode(&short_doc).unwrap();
    let resolved = resolve_issuer(&short_forms.long_form, &header, &params).unwrap();
    assert_eq!(resolved.alg, TEST);
    assert_eq!(resolved.public_key, short_key);
    assert_eq!(
        resolve_issuer(
            &short_forms.long_form,
            &header,
            &ResolveIssuerParams::default()
        )
        .unwrap_err()
        .to_string(),
        "Unsupported verification method codec"
    );
}

#[test]
fn refuses_a_token_whose_header_alg_differs_from_the_resolved_key_alg() {
    struct Resolver(Vec<u8>);
    impl kokuin_token::DIDMethodResolver for Resolver {
        fn method(&self) -> &str {
            "kokuin"
        }
        fn resolve(
            &self,
            _: &str,
            _: &ResolveIssuerHeader,
        ) -> Result<kokuin_token::ResolvedSigningKey, kokuin_token::MethodError> {
            Ok(kokuin_token::ResolvedSigningKey {
                alg: Algorithm::Ed25519,
                public_key: self.0.clone(),
            })
        }
    }
    let seed = [7; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let resolver = Resolver(key.to_vec());
    let doc = json!({
        "verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": multibase::encode(&[Algorithm::Ed25519.descriptor().multicodec, &key].concat()).unwrap()}],
        "authentication": ["#key"]
    });
    for iss in [
        did_key::encode(Algorithm::Ed25519, &key).unwrap(),
        peer4::encode(&doc).unwrap().long_form,
        "did:kokuin:test".into(),
    ] {
        let header = base64url::encode(
            json!({"typ": "JWT", "alg": "ES256", "kid": "#key"})
                .to_string()
                .as_bytes(),
        );
        let payload = base64url::encode(json!({"iss": iss}).to_string().as_bytes());
        let data = format!("{header}.{payload}");
        let signature = kokuin_crypto::sign_ed25519(&seed, data.as_bytes()).unwrap();
        let token = format!("{data}.{}", base64url::encode(&signature));
        let methods: &[&dyn kokuin_token::DIDMethodResolver] = &[&resolver];
        let error = verify_token(
            &token,
            &VerifyOptions {
                methods,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(error, kokuin_token::TokenError::Invalid(_)));
        assert_eq!(
            error.to_string(),
            "Invalid token: header algorithm does not match issuer key"
        );
    }
}

#[test]
fn refuses_a_did_key_that_carries_a_composite_key() {
    let key = kokuin_crypto::composite::public_key(&[9; 64]);
    let did = did_key::encode(Algorithm::Composite, &key).unwrap();
    assert_eq!(
        did_key::decode_in(SIGNATURE_ALGORITHMS, &did).unwrap().1,
        key
    );
    assert_eq!(
        did_key::decode(&did).unwrap_err().to_string(),
        "Invalid DID format: key too large"
    );
}

#[test]
fn refuses_a_did_peer4_that_carries_a_composite_key() {
    let key = kokuin_crypto::composite::public_key(&[9; 64]);
    let encoded =
        multibase::encode(&[Algorithm::Composite.descriptor().multicodec, &key].concat()).unwrap();
    let doc = json!({"verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": encoded}], "authentication": ["#key"]});
    let forms = peer4::encode(&doc).unwrap();
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            &ResolveIssuerHeader::default(),
            &ResolveIssuerParams {
                algorithms: Some(SIGNATURE_ALGORITHMS),
                ..Default::default()
            }
        )
        .unwrap()
        .public_key,
        key
    );
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            &ResolveIssuerHeader::default(),
            &Default::default()
        )
        .unwrap_err()
        .to_string(),
        "Invalid verification method: key too large"
    );
}

#[test]
fn keeps_the_did_key_length_cap() {
    let table: Vec<_> = SIGNATURE_ALGORITHMS
        .iter()
        .copied()
        .filter(|alg| *alg == Algorithm::Ed25519 || *alg == Algorithm::Es256)
        .collect();
    assert_eq!(did_key::max_encoded_key(&table), 64);
    assert_eq!(
        did_key::decode(&format!("did:key:z{}", "2".repeat(65)))
            .unwrap_err()
            .to_string(),
        "Invalid DID format: key too large"
    );
}

#[test]
fn checks_did_key_lengths_per_algorithm() {
    let table = table();
    for (algorithm, length) in [(Algorithm::Ed25519, 31), (Algorithm::Es256, 65), (TEST, 47)] {
        let did = did_key::encode(algorithm, &vec![1; length]).unwrap();
        let error = if algorithm == Algorithm::Es256 {
            let bytes = multibase::base58_decode(did.strip_prefix("did:key:z").unwrap()).unwrap();
            assert_eq!(
                did_key::algorithm_and_public_key_in(&table, &bytes)
                    .unwrap()
                    .1
                    .len(),
                65
            );
            assert_eq!(
                did_key::decode(&did).unwrap_err().to_string(),
                "Invalid DID format: key too large"
            );
            let mut wide_table = table.clone();
            static WIDE_ES256: std::sync::LazyLock<kokuin_crypto::SignatureDescriptor> =
                std::sync::LazyLock::new(|| kokuin_crypto::SignatureDescriptor {
                    max_encoded_key: 100,
                    ..*Algorithm::Es256.descriptor()
                });
            wide_table[0] = Algorithm::new(&WIDE_ES256);
            did_key::decode_in(&wide_table, &did).unwrap_err()
        } else {
            did_key::decode_in(&table, &did).unwrap_err()
        };
        assert_eq!(error.to_string(), "Invalid public key size");
    }
}

#[test]
fn agreement_algorithm_identity_uses_name() {
    static SAME_NAME: AgreementDescriptor = AgreementDescriptor {
        name: "X-Wing",
        multicodec: &[0xff],
        public_key_length: 99,
        max_encoded_key: 120,
    };
    static OTHER_NAME: AgreementDescriptor = AgreementDescriptor {
        name: "X-TEST",
        ..SAME_NAME
    };
    let first = AgreementAlgorithm::X_WING;
    let second = AgreementAlgorithm::new(&SAME_NAME);
    assert_eq!(first, second);
    assert_ne!(first, AgreementAlgorithm::new(&OTHER_NAME));
    assert_eq!(HashSet::from([first, second]).len(), 1);
    assert_eq!(format!("{first:?}"), "X-Wing");
}

#[test]
fn enforces_each_codec_cap_in_a_mixed_registry() {
    static CAPPED_ED25519: std::sync::LazyLock<kokuin_crypto::SignatureDescriptor> =
        std::sync::LazyLock::new(|| kokuin_crypto::SignatureDescriptor {
            max_encoded_key: 40,
            ..*Algorithm::Ed25519.descriptor()
        });
    let capped = Algorithm::new(&CAPPED_ED25519);
    let algorithms = [capped, TEST];
    let public_key = [1; 32];
    let did = did_key::encode(capped, &public_key).unwrap();
    assert_eq!(
        did_key::decode_in(&algorithms, &did)
            .unwrap_err()
            .to_string(),
        "Invalid DID format: key too large"
    );
    let encoded =
        multibase::encode(&[capped.descriptor().multicodec, &public_key].concat()).unwrap();
    let forms = peer4::encode(&json!({
        "verificationMethod": [{"id": "#sig", "type": "Multikey", "publicKeyMultibase": encoded}],
        "authentication": ["#sig"]
    }))
    .unwrap();
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            &ResolveIssuerHeader::default(),
            &ResolveIssuerParams {
                algorithms: Some(&algorithms),
                ..Default::default()
            }
        )
        .unwrap_err()
        .to_string(),
        "Invalid verification method: key too large"
    );
}

#[test]
fn honours_supplied_full_tables_in_every_verification_entry_point() {
    let seed = [9; 64];
    let key = kokuin_crypto::composite::public_key(&seed);
    let did = did_key::encode(Algorithm::Composite, &key).unwrap();
    let encoded =
        multibase::encode(&[Algorithm::Composite.descriptor().multicodec, &key].concat()).unwrap();
    let forms = peer4::encode(&json!({
        "verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": encoded}],
        "authentication": ["#key"]
    }))
    .unwrap();
    let rebuilt = SIGNATURE_ALGORITHMS.to_vec();
    for iss in [did, forms.long_form] {
        let header = base64url::encode(
            json!({"typ": "JWT", "alg": "ML-DSA-65-Ed25519"})
                .to_string()
                .as_bytes(),
        );
        let payload = base64url::encode(json!({"iss": iss}).to_string().as_bytes());
        let data = format!("{header}.{payload}");
        let signature = kokuin_crypto::sign(Algorithm::Composite, &seed, data.as_bytes()).unwrap();
        let token = format!("{data}.{}", base64url::encode(&signature));
        assert!(
            verify_token(&token, &VerifyOptions::default())
                .unwrap_err()
                .to_string()
                .contains("key too large")
        );
        for table in [SIGNATURE_ALGORITHMS, rebuilt.as_slice()] {
            let resolved = resolve_issuer(
                &iss,
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams {
                    algorithms: Some(table),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(resolved.public_key, key);
            let verified = verify_token(
                &token,
                &VerifyOptions {
                    algorithms: Some(table),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(verified.public_key, key);
            assert_eq!(verified.alg, Algorithm::Composite);
        }
    }
}
