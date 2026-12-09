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
    SIGNATURE_ALGORITHMS.iter().copied().chain([TEST]).collect()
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
    assert_eq!(did_key::max_encoded_key(SIGNATURE_ALGORITHMS), 64);
    assert_eq!(did_key::max_encoded_key(&table), 80);
    for (algorithms, length) in [(SIGNATURE_ALGORITHMS, 65), (table.as_slice(), 81)] {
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
fn checks_the_signature_with_the_resolved_key_s_algorithm() {
    let seed = [7; 32];
    let key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let iss = did_key::encode(Algorithm::Ed25519, &key).unwrap();
    let header = base64url::encode(json!({"typ": "JWT", "alg": "ES256"}).to_string().as_bytes());
    let payload = base64url::encode(json!({"iss": iss}).to_string().as_bytes());
    let data = format!("{header}.{payload}");
    let signature = kokuin_crypto::sign_ed25519(&seed, data.as_bytes()).unwrap();
    let token = format!("{data}.{}", base64url::encode(&signature));
    let verified = verify_token(&token, &VerifyOptions::default()).unwrap();
    assert_eq!(verified.alg, Algorithm::Ed25519);
    assert_eq!(verified.public_key, key);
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
        name: "X25519",
        multicodec: &[0xff],
        public_key_length: 99,
        max_encoded_key: 120,
    };
    static OTHER_NAME: AgreementDescriptor = AgreementDescriptor {
        name: "X-TEST",
        ..SAME_NAME
    };
    let first = AgreementAlgorithm::X25519;
    let second = AgreementAlgorithm::new(&SAME_NAME);
    assert_eq!(first, second);
    assert_ne!(first, AgreementAlgorithm::new(&OTHER_NAME));
    assert_eq!(HashSet::from([first, second]).len(), 1);
    assert_eq!(format!("{first:?}"), "X25519");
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
