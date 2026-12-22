#[path = "support/test_algorithm.rs"]
mod test_algorithm;

use std::collections::HashSet;

use kokuin_crypto::{AgreementAlgorithm, AgreementDescriptor, Algorithm, SIGNATURE_ALGORITHMS};
use kokuin_token::{
    ResolveIssuerHeader, ResolveIssuerParams, VerifyOptions, did_key, multibase, peer4,
    resolve_issuer, sign_token, stringify_token, verify_token,
};
use serde_json::{Map, Value, json};
use sozai_codec::base64url;
use test_algorithm::{TEST, TestSigner};

fn with_peer_keys(mut doc: Value) -> Value {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/multi-key-documents.json"
    ))
    .unwrap();
    let methods = doc["verificationMethod"].as_array_mut().unwrap();
    for (index, method) in fixtures[0]["doc"]["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .enumerate()
    {
        let mut method = method.clone();
        method["id"] = json!(if index == 0 {
            "#multi-kem"
        } else {
            "#multi-authority"
        });
        methods.push(method);
    }
    doc["keyAgreement"] = json!(["#multi-kem"]);
    doc["assertionMethod"] = json!(["#multi-authority"]);
    doc
}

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
        kokuin_token::KeyPurpose::Write,
        &VerifyOptions {
            algorithms: Some(&table),
            methods: &[&signer],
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
        verify_token(
            &token,
            kokuin_token::KeyPurpose::Write,
            &VerifyOptions::default()
        )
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
    assert!(did_key::encode(TEST, &signer.public_key).is_err());
    let bytes = [TEST.descriptor().multicodec, &signer.public_key].concat();
    let encoded = multibase::encode(&bytes).unwrap();
    let doc = with_peer_keys(json!({
        "verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": encoded}],
        "authentication": ["#key"]
    }));
    let forms = peer4::encode(&doc).unwrap();
    let header = ResolveIssuerHeader::default();
    let params = ResolveIssuerParams {
        algorithms: Some(&table),
        ..ResolveIssuerParams::default()
    };
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            kokuin_token::KeyPurpose::Write,
            &header,
            &params
        )
        .unwrap_err()
        .to_string(),
        "unknown-codec"
    );
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            kokuin_token::KeyPurpose::Write,
            &header,
            &ResolveIssuerParams::default()
        )
        .unwrap_err()
        .to_string(),
        "unknown-codec"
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
                alg: Algorithm::Composite,
                public_key: self.0.clone(),
            })
        }
    }
    let seed = [7; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let resolver = Resolver(kokuin_crypto::composite::public_key(&[7; 64]).to_vec());
    let doc = with_peer_keys(json!({
        "verificationMethod": [{"id": "#key", "type": "Multikey", "publicKeyMultibase": multibase::encode(&[Algorithm::Ed25519.descriptor().multicodec, &key].concat()).unwrap()}],
        "authentication": ["#key"]
    }));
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
            if kokuin_token::is_controller_did(&iss) {
                kokuin_token::KeyPurpose::Authority
            } else {
                kokuin_token::KeyPurpose::Write
            },
            &VerifyOptions {
                methods,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.reason(),
            Some(kokuin_token::error_registry::INVALID_TOKEN)
        );
        assert_eq!(
            error.to_string(),
            "Invalid token: header algorithm does not match issuer key"
        );
    }
}

#[test]
fn refuses_a_did_key_that_carries_a_composite_key() {
    let key = kokuin_crypto::composite::public_key(&[9; 64]);
    let did = format!(
        "did:key:{}",
        multibase::encode(&[Algorithm::Composite.descriptor().multicodec, &key].concat()).unwrap()
    );
    assert!(did_key::decode_in(SIGNATURE_ALGORITHMS, &did).is_err());
    assert_eq!(
        did_key::decode(&did).unwrap_err().to_string(),
        "Invalid DID format: key too large"
    );
}

#[test]
fn refuses_a_did_peer4_that_carries_a_composite_key() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/multi-key-documents.json"
    ))
    .unwrap();
    let mut doc = fixtures[0]["doc"].clone();
    doc["authentication"] = json!(["#key-2"]);
    doc["assertionMethod"] = json!(["#key-0"]);
    let forms = peer4::encode(&doc).unwrap();
    for algorithms in [None, Some(SIGNATURE_ALGORITHMS)] {
        assert_eq!(
            resolve_issuer(
                &forms.long_form,
                kokuin_token::KeyPurpose::Write,
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams {
                    algorithms,
                    ..Default::default()
                }
            )
            .unwrap_err()
            .to_string(),
            "authentication"
        );
    }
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
    for (algorithm, length) in [(Algorithm::Ed25519, 31), (Algorithm::Es256, 65)] {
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
        assert_eq!(
            error.to_string(),
            if algorithm == Algorithm::Es256 {
                "Invalid DID format: key too large"
            } else {
                "Invalid public key size"
            }
        );
    }
}

#[test]
fn agreement_algorithm_identity_uses_name() {
    static SAME_NAME: AgreementDescriptor = AgreementDescriptor {
        security: kokuin_crypto::Security::Classical,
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
    let forms = peer4::encode(&with_peer_keys(json!({
        "verificationMethod": [{"id": "#sig", "type": "Multikey", "publicKeyMultibase": encoded}],
        "authentication": ["#sig"]
    })))
    .unwrap();
    assert_eq!(
        resolve_issuer(
            &forms.long_form,
            kokuin_token::KeyPurpose::Write,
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
fn rejects_composite_did_key_in_every_verification_entry_point() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/did-key-policy.json"
    ))
    .unwrap();
    let iss = fixture["issuer"].as_str().unwrap();
    let signed: kokuin_token::SignedToken = kokuin_token::decode_signed_token(&format!(
        "{}.{}",
        fixture["signed"]["data"].as_str().unwrap(),
        fixture["signed"]["signature"].as_str().unwrap()
    ))
    .unwrap();
    let rebuilt = SIGNATURE_ALGORITHMS.to_vec();
    for table in [SIGNATURE_ALGORITHMS, rebuilt.as_slice()] {
        for case in fixture["cases"].as_array().unwrap() {
            let token = match case.as_str().unwrap() {
                "raw" => format!("{}.{}", signed.data, signed.signature),
                "signed" => stringify_token(&signed).unwrap(),
                "verified" => {
                    let verified = kokuin_token::VerifiedToken {
                        verified_for: kokuin_token::KeyPurpose::Write,
                        data: signed.data.clone(),
                        header: signed.header.clone(),
                        payload: signed.payload.clone(),
                        signature: signed.signature.clone(),
                        public_key: fixture["publicKey"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|v| u8::try_from(v.as_u64().unwrap()).unwrap())
                            .collect(),
                        alg: Algorithm::Composite,
                    };
                    format!("{}.{}", verified.data, verified.signature)
                }
                _ => panic!("Unknown fixture input"),
            };
            assert_eq!(
                verify_token(
                    &token,
                    kokuin_token::KeyPurpose::Write,
                    &VerifyOptions {
                        algorithms: Some(table),
                        ..Default::default()
                    }
                )
                .unwrap_err()
                .to_string(),
                fixture["error"].as_str().unwrap()
            );
        }
        assert!(did_key::decode_in(table, iss).is_err());
        assert!(
            resolve_issuer(
                iss,
                kokuin_token::KeyPurpose::Write,
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams {
                    algorithms: Some(table),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
    assert!(
        did_key::encode(
            Algorithm::Composite,
            &kokuin_crypto::composite::public_key(&[9; 64])
        )
        .is_err()
    );
}

#[test]
fn keeps_full_table_support_for_valid_peer_documents() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/multi-key-documents.json"
    ))
    .unwrap();
    let did = peer4::encode(&fixtures[0]["doc"]).unwrap().long_form;
    let keys = kokuin_token::document::signing_keys_of(
        &did,
        kokuin_token::document::Relationship::AssertionMethod,
    )
    .unwrap();
    assert_eq!(keys[0].alg, Algorithm::Composite);
    let rebuilt = SIGNATURE_ALGORITHMS.to_vec();
    for table in [SIGNATURE_ALGORITHMS, rebuilt.as_slice()] {
        assert_eq!(
            resolve_issuer(
                &did,
                kokuin_token::KeyPurpose::Write,
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams {
                    algorithms: Some(table),
                    ..Default::default()
                }
            )
            .unwrap()
            .alg,
            Algorithm::Ed25519
        );
    }
}
