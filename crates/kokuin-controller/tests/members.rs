use kokuin_controller::{
    ADD_DID_MISMATCH, ControllerResolver, SNAPSHOT_MEMBER_DID_MISMATCH, did_from_inception,
    encode_key, fold_log, try_digest_of,
};
use kokuin_crypto::xwing::xwing_derive_key_pair;
use kokuin_crypto::{AgreementAlgorithm, Algorithm};
use kokuin_token::{DIDMethodResolver, KeyAlgorithm, MemberQuery, normalize_did, peer4};
use serde_json::{Value, json};
use sozai_codec::base64url;
use sozai_json::canonical;

fn key() -> String {
    encode_key(
        KeyAlgorithm::Signature(Algorithm::Composite),
        &kokuin_crypto::composite::public_key(&[7; 64]),
    )
}

fn signed(event: Value) -> Value {
    let sig =
        kokuin_crypto::composite::sign(&[7; 64], canonical::stringify(&event).unwrap().as_bytes());
    json!({"event": event, "sigs": [base64url::encode(&sig)]})
}

fn member(fill: u8) -> Value {
    let (_, public) = xwing_derive_key_pair(&[fill; 32]).unwrap();
    let kem = encode_key(KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING), &public);
    let signing = encode_key(KeyAlgorithm::Signature(Algorithm::Ed25519), &[fill; 32]);
    let authority = encode_key(
        KeyAlgorithm::Signature(Algorithm::Composite),
        &kokuin_crypto::composite::public_key(&[9; 64]),
    );
    let peer = peer4::encode(&json!({"@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{"id": "#key-0", "type": "Multikey", "publicKeyMultibase": signing},
            {"id": "#key-1", "type": "Multikey", "publicKeyMultibase": kem},
            {"id": "#key-2", "type": "Multikey", "publicKeyMultibase": authority}],
        "authentication": ["#key-0"], "keyAgreement": ["#key-1"], "assertionMethod": ["#key-2"]}))
    .unwrap();
    json!({"did": peer.long_form, "key": signing, "add": try_digest_of(&json!(fill)).unwrap(), "lease": 100})
}

fn chain(members: Value) -> (String, Value) {
    let agreement = encode_key(
        KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
        &xwing_derive_key_pair(&[1; 32]).unwrap().1,
    );
    let icp = signed(
        json!({"v":1,"t":"icp","crit":true,"g":0,"s":0,"k":[key()],"kt":1,"n":[try_digest_of(&json!(key())).unwrap()],"nt":1,"r":try_digest_of(&json!(key())).unwrap(),"ka":[agreement]}),
    );
    let did = did_from_inception(&icp["event"]);
    let rot = signed(
        json!({"v":1,"t":"rot","crit":true,"i":did,"g":0,"s":1,"p":try_digest_of(&icp["event"]).unwrap(),"k":[key()],"kt":1,"n":[try_digest_of(&json!(key())).unwrap()],"nt":1,"ka":[agreement],"m":members,"d":[]}),
    );
    (did, json!([icp, rot]))
}

#[test]
fn snapshot_with_a_did_key_member_is_rejected() {
    let mut entry = member(11);
    entry["did"] = json!(format!("did:key:{}", entry["key"].as_str().unwrap()));
    let (did, chain) = chain(json!([entry]));
    let error = fold_log(&did, &json!({"chain":chain,"events":[]})).unwrap_err();
    assert_eq!(error.reason, SNAPSHOT_MEMBER_DID_MISMATCH);
}

#[test]
fn add_with_a_did_key_member_is_rejected() {
    let (did, chain) = chain(json!([]));
    let icp = chain[0].clone();
    let epoch = try_digest_of(&icp["event"]).unwrap();
    let entry = member(11);
    let add = signed(
        json!({"v":1,"t":"add","crit":true,"i":did,"g":0,"e":epoch,"p":[epoch],"did":format!("did:key:{}",entry["key"].as_str().unwrap()),"key":entry["key"],"lease":100}),
    );
    let folded = fold_log(&did, &json!({"chain":[icp],"events":[add]})).unwrap();
    let detail = kokuin_controller::fold_epoch_detailed(
        &did,
        &folded.states,
        std::slice::from_ref(&add),
        None,
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        detail
            .reasons
            .get(&try_digest_of(&add["event"]).unwrap())
            .map(String::as_str),
        Some(ADD_DID_MISMATCH)
    );
}

#[test]
fn rot_with_four_long_form_members_fits_the_page_budget() {
    const CONTROLLER_LOG_PAGE_BYTES: usize = 65_536;
    const PAGE_BASE_BYTES: usize = 64;
    let (did, chain) = chain(json!([member(11), member(12), member(13), member(14)]));
    let size = serde_json::to_string(&serde_json::to_string(&chain[1]).unwrap())
        .unwrap()
        .len();
    println!(
        "rot size: {size}; page bytes: {}",
        PAGE_BASE_BYTES + size + 1
    );
    assert!(PAGE_BASE_BYTES + size < CONTROLLER_LOG_PAGE_BYTES);
    assert!(fold_log(&did, &json!({"chain":chain,"events":[]})).is_ok());
}
#[test]
fn lists_effective_members_sorted_by_did() {
    let entries = vec![member(11), member(12), member(13), member(14)];
    let (did, chain) = chain(json!(entries));
    let resolver = ControllerResolver::new(Box::new(move |_| {
        Ok(Some(json!({"chain":chain,"events":[]})))
    }));
    let listed = resolver.list_members(&did, 99.0).unwrap();
    let mut expected = entries.clone();
    expected.sort_by_key(|entry| normalize_did(entry["did"].as_str().unwrap()));
    assert_eq!(listed.len(), 4);
    for (actual, entry) in listed.iter().zip(expected) {
        assert_eq!(actual.did, normalize_did(entry["did"].as_str().unwrap()));
        assert_eq!(actual.long_form, entry["did"]);
        assert_eq!(actual.key, entry["key"]);
        assert_eq!(actual.add, entry["add"]);
        assert_eq!(actual.lease, 100.0);
    }
    assert_eq!(resolver.frozen().list_members(&did, 99.0).unwrap(), listed);
    assert!(resolver.list_members(&did, 100.0).unwrap().is_empty());
}

#[test]
fn a_member_without_an_end_stays_a_member_until_removed() {
    const NO_END_LEASE_SECONDS: u64 = 253_402_300_799;
    let (did, chain) = chain(json!([]));
    let epoch = try_digest_of(&chain[1]["event"]).unwrap();
    let entry = member(11);
    let added = signed(
        json!({"v":1,"t":"add","crit":true,"i":did,"g":0,"e":epoch,"p":[epoch],"did":entry["did"],"key":entry["key"],"lease":NO_END_LEASE_SECONDS}),
    );
    let add = try_digest_of(&added["event"]).unwrap();
    let removed =
        signed(json!({"v":1,"t":"rmv","crit":true,"i":did,"g":0,"e":epoch,"p":[add],"add":add}));
    let resolver = |events: Value| {
        let log = json!({"chain":chain,"events":events});
        ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))))
    };
    let active = resolver(json!([added]));
    let after_removal = resolver(json!([added, removed]));
    for at in [1_798_761_600.0, 253_402_300_798.0] {
        let listed = active.list_members(&did, at).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].add, add);
        assert!(after_removal.list_members(&did, at).unwrap().is_empty());
    }
    let query = MemberQuery {
        did: entry["did"].as_str().unwrap().to_owned(),
        add: add.clone(),
        generation: 0,
    };
    let resolved = active.resolve_member(&did, &query).unwrap().unwrap();
    assert_eq!(resolved.lease, NO_END_LEASE_SECONDS);
    assert!(
        active
            .list_members(&did, 253_402_300_799.0)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn omits_removed_denied_and_lease_expired_members() {
    let entries = vec![member(11), member(12), member(13), member(14)];
    let (did, chain) = chain(json!(entries));
    let epoch = try_digest_of(&chain[1]["event"]).unwrap();
    let epoch_event = |kind: &str, fields: Value| {
        let mut event = json!({"v":1,"t":kind,"crit":true,"i":did,"g":0,"e":epoch,"p":[epoch]});
        event
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        signed(event)
    };
    let removed = epoch_event("rmv", json!({"add":entries[0]["add"]}));
    let denied = epoch_event(
        "rev",
        json!({"x":normalize_did(entries[1]["did"].as_str().unwrap())}),
    );
    let renewed = epoch_event("ren", json!({"add":entries[2]["add"],"lease":200}));
    let log = json!({"chain":chain,"events":[removed,denied,renewed]});
    let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
    let listed = resolver.list_members(&did, 100.0).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].long_form, entries[2]["did"]);
    assert_eq!(listed[0].lease, 200.0);
}

#[test]
fn omits_members_of_an_earlier_generation() {
    let (did, mut chain) = chain(json!([member(11)]));
    let mut event = chain[1]["event"].clone();
    event["g"] = json!(1);
    event["s"] = json!(0);
    event["p"] = json!(try_digest_of(&chain[0]["event"]).unwrap());
    event.as_object_mut().unwrap().remove("m");
    let mut reset = signed(event);
    reset["recoveryKey"] = json!(key());
    chain.as_array_mut().unwrap().push(reset);
    let resolver = ControllerResolver::new(Box::new(move |_| {
        Ok(Some(json!({"chain":chain,"events":[]})))
    }));
    assert!(resolver.list_members(&did, 0.0).unwrap().is_empty());
}

#[test]
fn key_names_are_sha256_digests() {
    use kokuin_controller::{is_key_target, key_target};
    let encoded = key();
    let target = key_target(&encoded);
    assert_eq!(
        target,
        format!("#{}", try_digest_of(&json!(encoded)).unwrap())
    );
    assert_eq!(target.len(), 48);
    assert!(is_key_target(&target));
    for invalid in [
        "#".to_owned(),
        "#zSomeRetiredKey".to_owned(),
        format!("#{encoded}"),
    ] {
        assert!(!is_key_target(&invalid));
    }
}
