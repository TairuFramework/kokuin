use kokuin_controller::{
    CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS, FoldedView, KeyAlgorithm,
    MEMBER_PIN_ALGORITHMS, MemberEntry, MemberState, SNAPSHOT_MALFORMED, did_from_inception,
    encode_key, fold_log, member_from, signing_key_from, try_decode_key, try_decode_key_in,
    try_digest_of, verify_signatures,
};
use kokuin_crypto::{AgreementAlgorithm, Algorithm, SignatureDescriptor, hash_blake3};
use kokuin_token::{MemberQuery, ResolveIssuerHeader};
use serde_json::{Value, json};
use sozai_codec::base64url;
use sozai_json::canonical;

fn test_verify(signature: &[u8], message: &[u8], public_key: &[u8]) -> bool {
    signature == hash_blake3(&[public_key, message].concat(), 96).unwrap()
}

static TEST_BLAKE3: SignatureDescriptor = SignatureDescriptor {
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

const TEST: Algorithm = Algorithm::new(&TEST_BLAKE3);

fn root_key() -> String {
    encode_key(
        KeyAlgorithm::Signature(Algorithm::Composite),
        &kokuin_crypto::composite::public_key(&[7; 64]),
    )
}

fn root_signature(event: &Value) -> Value {
    json!(base64url::encode(&kokuin_crypto::composite::sign(
        &[7; 64],
        canonical::stringify(event).unwrap().as_bytes()
    )))
}

fn test_signature(event: &Value, public_key: &[u8]) -> Value {
    json!(base64url::encode(
        &hash_blake3(
            &[public_key, canonical::stringify(event).unwrap().as_bytes()].concat(),
            96
        )
        .unwrap()
    ))
}

fn inception(keys: &[String]) -> Value {
    json!({"v": 1, "t": "icp", "g": 0, "s": 0, "k": keys, "kt": keys.len(),
        "n": [try_digest_of(&json!(root_key())).unwrap()], "nt": 1, "r": "recovery",
        "ka": [encode_key(KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING), &[3; 1216])]})
}

#[test]
fn decodes_a_key_whose_codec_is_longer_than_two_bytes() {
    let key = hash_blake3(b"test seed", 48).unwrap();
    let encoded = encode_key(KeyAlgorithm::Signature(TEST), &key);
    assert!(encoded.len() > 64 && encoded.len() <= 80);
    assert_eq!(
        try_decode_key_in(
            &encoded,
            &[Algorithm::Ed25519, TEST],
            CONTROLLER_AGREEMENT_ALGORITHMS
        ),
        Some((KeyAlgorithm::Signature(TEST), key))
    );
    for length in [47, 49] {
        assert_eq!(
            try_decode_key_in(
                &encode_key(KeyAlgorithm::Signature(TEST), &vec![1; length]),
                &[TEST],
                &[]
            ),
            None
        );
    }
}

#[test]
fn refuses_keys_outside_the_role_policy() {
    let event = inception(&[root_key()]);
    let did = did_from_inception(&event);
    let folded = fold_log(
        &did,
        &json!({"chain": [{"event": event, "sigs": [root_signature(&event)]}], "events": []}),
    )
    .unwrap();
    let mut view = FoldedView {
        states: folded.states,
        head: folded.head,
    };
    for (algorithm, key) in [
        (Algorithm::Es256, vec![2; 33]),
        (TEST, hash_blake3(b"seed", 48).unwrap()),
    ] {
        let encoded = encode_key(KeyAlgorithm::Signature(algorithm), &key);
        assert_eq!(try_decode_key(&encoded), None);
        view.head.keys = vec![encoded.clone()];
        assert_eq!(
            signing_key_from(
                &did,
                &view,
                &ResolveIssuerHeader {
                    kid: Some(json!(kokuin_controller::key_target(&encoded))),
                },
                false
            )
            .unwrap_err()
            .message(),
            format!("Unrecognised key encoding: {encoded}")
        );
    }
    let event = inception(&[encode_key(
        KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
        &[3; 1216],
    )]);
    assert_eq!(
        fold_log(
            &did_from_inception(&event),
            &json!({"chain": [{"event": event, "sigs": [root_signature(&event)]}], "events": []})
        )
        .unwrap_err()
        .reason,
        "invalid inception"
    );
}

#[test]
fn verifies_an_inception_signed_by_a_test_algorithm_key_under_its_policy() {
    let key = hash_blake3(b"test seed", 48).unwrap();
    let keys = [encode_key(KeyAlgorithm::Signature(TEST), &key)];
    let event = inception(&keys);
    let sigs = [test_signature(&event, &key)];
    assert!(verify_signatures(&event, &sigs, &keys, &[TEST]));
    assert!(!verify_signatures(
        &event,
        &sigs,
        &keys,
        CONTROLLER_SIGNING_ALGORITHMS
    ));
}

#[test]
fn refuses_an_event_whose_k_holds_keys_of_two_algorithms() {
    let key = hash_blake3(b"test seed", 48).unwrap();
    let keys = [root_key(), encode_key(KeyAlgorithm::Signature(TEST), &key)];
    let event = inception(&keys);
    let sigs = [root_signature(&event), test_signature(&event, &key)];
    let policy = [Algorithm::Composite, TEST];
    assert!(!verify_signatures(&event, &sigs, &keys, &policy));
    assert!(!verify_signatures(&event, &sigs[..1], &keys, &policy));
    assert!(!verify_signatures(
        &event,
        &[sigs[1].clone(), sigs[0].clone()],
        &keys,
        &policy
    ));
    assert!(!verify_signatures(
        &event,
        &[sigs[0].clone(), sigs[0].clone()],
        &keys,
        &policy
    ));
}

#[test]
fn keeps_member_pins_ed25519_only() {
    assert_eq!(MEMBER_PIN_ALGORITHMS, &[Algorithm::Ed25519]);
    assert_eq!(MEMBER_PIN_ALGORITHMS, kokuin_token::MEMBER_PIN_ALGORITHMS);
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/device-documents.json"
    ))
    .unwrap();
    let mut doc = fixtures[0]["doc"].clone();
    doc["verificationMethod"][0]["publicKeyMultibase"] = json!(encode_key(
        KeyAlgorithm::Signature(Algorithm::Ed25519),
        &[4; 32]
    ));
    let member_did = kokuin_token::peer4::encode(&doc).unwrap().long_form;
    let event = inception(&[root_key()]);
    let did = did_from_inception(&event);
    for (algorithm, key) in [
        (
            KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
            vec![3; 1216],
        ),
        (KeyAlgorithm::Signature(Algorithm::Es256), vec![2; 33]),
        (KeyAlgorithm::Signature(Algorithm::Ed25519), vec![4; 32]),
    ] {
        let pin = encode_key(algorithm, &key);
        for member_field in ["m", "u"] {
            let mut rotate = json!({"v": 1, "t": "rot", "i": did, "g": 0, "s": 1,
            "p": try_digest_of(&event).unwrap(), "k": [root_key()], "kt": 1,
            "n": [try_digest_of(&json!(root_key())).unwrap()], "nt": 1, "ka": event["ka"], "m": [{"did": member_did,
                "key": pin, "add": "member-add", "lease": 1000}], "d": []});
            if member_field == "u" {
                rotate["u"] = rotate["m"].take();
                rotate["m"] = json!([]);
            }
            let result = fold_log(
                &did,
                &json!({"chain": [
            {"event": event, "sigs": [root_signature(&event)]},
            {"event": rotate, "sigs": [root_signature(&rotate)]}], "events": []}),
            );
            if algorithm == KeyAlgorithm::Signature(Algorithm::Ed25519) {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert_eq!(result.unwrap_err().reason, SNAPSHOT_MALFORMED);
            }
        }
    }
}

#[test]
fn resolves_member_pins_and_preserves_refusal_messages() {
    let event = inception(&[root_key()]);
    let did = did_from_inception(&event);
    let mut head = fold_log(
        &did,
        &json!({"chain": [{"event": event, "sigs": [root_signature(&event)]}], "events": []}),
    )
    .unwrap()
    .head;
    let query = MemberQuery {
        did: "did:key:member".into(),
        add: "member-add".into(),
        generation: 0,
    };
    let agreement_pin = encode_key(
        KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
        &[3; 1216],
    );
    let es256_pin = encode_key(KeyAlgorithm::Signature(Algorithm::Es256), &[2; 33]);
    let test_pin = encode_key(
        KeyAlgorithm::Signature(TEST),
        &hash_blake3(b"member", 48).unwrap(),
    );
    for (pin, expected) in [
        (
            agreement_pin,
            format!(
                "Controller {did} did:key:member is not an effective management member: pinned key is not Ed25519: X-Wing"
            ),
        ),
        (
            es256_pin.clone(),
            format!("Unrecognised key encoding: {es256_pin}"),
        ),
        (
            test_pin.clone(),
            format!("Unrecognised key encoding: {test_pin}"),
        ),
        (
            "malformed".into(),
            "Unrecognised key encoding: malformed".into(),
        ),
        (
            encode_key(KeyAlgorithm::Signature(Algorithm::Ed25519), &[4; 32]),
            String::new(),
        ),
    ] {
        head.members.insert(
            &query.add,
            MemberState {
                entry: MemberEntry {
                    did: query.did.clone(),
                    key: pin,
                    add: query.add.clone(),
                    lease: 1000.0,
                },
                removed: false,
                effective: true,
            },
        );
        let result = member_from(&did, &head, &query);
        if expected.is_empty() {
            let member = result.unwrap();
            assert_eq!(member.key.alg, Algorithm::Ed25519);
            assert_eq!(member.key.public_key, vec![4; 32]);
            assert_eq!(member.lease, 1000);
        } else {
            assert_eq!(result.unwrap_err().message(), expected);
        }
    }
}

#[test]
fn accepts_x_wing_ka_and_rejects_wrong_length_ka() {
    for (algorithm, public_key, accepted) in [
        (AgreementAlgorithm::X_WING, vec![3; 1216], true),
        (AgreementAlgorithm::X_WING, vec![3; 32], false),
    ] {
        let mut event = inception(&[root_key()]);
        event["ka"] = json!([encode_key(KeyAlgorithm::Agreement(algorithm), &public_key)]);
        let result = fold_log(
            &did_from_inception(&event),
            &json!({
                "chain": [{"event": event, "sigs": [root_signature(&event)]}], "events": []
            }),
        );
        assert_eq!(result.is_ok(), accepted, "{result:?}");
    }
}

#[test]
fn merge_keeps_rotations_superseded_by_a_reset() {
    use kokuin_controller::{
        ControllerLog, EpochLimits, LogStore, MemoryLogStore, authoritative_log,
    };

    let mut icp = inception(&[root_key()]);
    icp["r"] = json!(try_digest_of(&json!(root_key())).unwrap());
    let did = did_from_inception(&icp);
    let signed = |event: &Value| json!({"event": event, "sigs": [root_signature(event)]});
    let rotate = |prior: &Value, generation: u64, seq: u64, ka: u8| {
        json!({"v": 1, "t": "rot", "i": did, "g": generation, "s": seq,
            "p": try_digest_of(prior).unwrap(), "k": [root_key()], "kt": 1,
            "n": [try_digest_of(&json!(root_key())).unwrap()], "nt": 1,
            "ka": [encode_key(KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING), &[ka; 1216])],
            "m": [], "d": ["did:key:zRecovery"]})
    };
    let r1 = rotate(&icp, 0, 1, 4);
    let r2 = rotate(&r1, 0, 2, 5);
    let reset = rotate(&icp, 1, 0, 6);
    let mut signed_reset = signed(&reset);
    signed_reset["recoveryKey"] = json!(root_key());
    let next = rotate(&reset, 1, 1, 7);
    let recovery = json!({"chain": [signed(&icp), signed_reset, signed(&next)], "events": []});
    for include_reset in [false, true] {
        let mut chain = vec![signed(&icp), signed(&r1), signed(&r2)];
        if include_reset {
            chain.push(signed_reset.clone());
        }
        let full = ControllerLog {
            chain,
            events: vec![],
        };
        fold_log(&did, &full.to_value()).unwrap();
        let store = MemoryLogStore::default();
        store.merge(&did, &mut |_| Ok(full.clone())).unwrap();
        let merged = store
            .merge(&did, &mut |seen| {
                Ok(authoritative_log(&did, &recovery, seen, "test", EpochLimits::default())?.log)
            })
            .unwrap();
        let head = fold_log(&did, &merged.to_value()).unwrap().head;
        assert_eq!(head.digest, try_digest_of(&next).unwrap());
        assert_eq!(head.agreement, vec![next["ka"][0].as_str().unwrap()]);
        assert_eq!(
            head.agreement_history
                .iter()
                .map(|record| record.key.as_str())
                .collect::<Vec<_>>(),
            [&icp, &r1, &r2, &reset, &next].map(|event| event["ka"][0].as_str().unwrap())
        );
        assert_eq!(store.get(&did), Some(merged));
    }
}

#[test]
fn resolver_omits_a_denied_current_agreement_key() {
    use kokuin_controller::{agreement_keys_from, key_target};

    let event = inception(&[root_key()]);
    let did = did_from_inception(&event);
    let mut head = fold_log(
        &did,
        &json!({"chain": [{"event": event,
        "sigs": [root_signature(&event)]}], "events": []}),
    )
    .unwrap()
    .head;
    let current = head.agreement[0].clone();
    assert_eq!(agreement_keys_from(&did, &head).unwrap().len(), 1);
    head.deny.insert(key_target(&current));
    assert!(head.deny.contains(&key_target(&current)));
    assert!(agreement_keys_from(&did, &head).unwrap().is_empty());
}

#[test]
fn controllers_require_composite_keys() {
    assert_eq!(CONTROLLER_SIGNING_ALGORITHMS, &[Algorithm::Composite]);
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/fixtures/step-3-controller.json"
    ))
    .unwrap();
    let result = fold_log(fixture["did"].as_str().unwrap(), &fixture["log"]);
    assert_eq!(result.unwrap_err().reason, "invalid inception");
}
