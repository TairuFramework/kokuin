use kokuin_controller::{
    ControllerResolver, KeyAlgorithm, did_from_inception, encode_key, fold_epoch_detailed,
    fold_log, key_target, try_digest_of,
};
use kokuin_crypto::{AgreementAlgorithm, Algorithm};
use kokuin_token::{MemberQuery, peer4};
use serde_json::{Value, json};
use sozai_codec::base64url;
use sozai_json::canonical;

fn signed(event: Value) -> Value {
    let sig =
        kokuin_crypto::composite::sign(&[7; 64], canonical::stringify(&event).unwrap().as_bytes());
    json!({"event":event,"sigs":[base64url::encode(&sig)]})
}
fn fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/document-denials.json"
    ))
    .unwrap()
}
fn setup(target: Option<&str>) -> (String, Value, Value) {
    let doc = fixtures()["doc"].clone();
    let peer = peer4::encode(&doc).unwrap();
    let member = json!({"did":peer.long_form,"key":doc["verificationMethod"][0]["publicKeyMultibase"],"add":try_digest_of(&json!("member")).unwrap(),"lease":2000000000});
    let key = encode_key(
        KeyAlgorithm::Signature(Algorithm::Composite),
        &kokuin_crypto::composite::public_key(&[7; 64]),
    );
    let agreement = encode_key(
        KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
        &kokuin_crypto::xwing::xwing_derive_key_pair(&[8; 32])
            .unwrap()
            .1,
    );
    let commitment = try_digest_of(&json!(key)).unwrap();
    let icp = signed(
        json!({"v":1,"t":"icp","crit":true,"g":0,"s":0,"k":[key],"kt":1,"n":[commitment],"nt":1,"r":commitment,"ka":[agreement]}),
    );
    let did = did_from_inception(&icp["event"]);
    let rot = signed(
        json!({"v":1,"t":"rot","crit":true,"i":did,"g":0,"s":1,"p":try_digest_of(&icp["event"]).unwrap(),"k":[key],"kt":1,"n":[commitment],"nt":1,"ka":[agreement],"m":[member],"d":target.into_iter().collect::<Vec<_>>()}),
    );
    (did, json!([icp, rot]), member)
}
#[test]
fn snapshot_and_rev_denials_cover_every_document_method_cold_and_warm() {
    let fixtures = fixtures();
    let doc = &fixtures["doc"];
    let peer = peer4::encode(doc).unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let target = if let Some(relationship) = case["relationship"].as_str() {
            let reference = &doc[relationship][0];
            let method = doc["verificationMethod"]
                .as_array()
                .unwrap()
                .iter()
                .find(|method| method["id"] == *reference)
                .unwrap();
            key_target(method["publicKeyMultibase"].as_str().unwrap())
        } else {
            peer.short_form.clone()
        };
        for snapshot in [true, false] {
            let (did, chain, member) = setup(snapshot.then_some(target.as_str()));
            let epoch = try_digest_of(&chain[1]["event"]).unwrap();
            let rev = signed(
                json!({"v":1,"t":"rev","crit":true,"i":did,"g":0,"e":epoch,"p":[epoch],"x":target}),
            );
            let events = if snapshot { vec![] } else { vec![rev.clone()] };
            let folded = fold_log(&did, &json!({"chain":chain,"events":events})).unwrap();
            assert!(
                !folded
                    .head
                    .members
                    .get(member["add"].as_str().unwrap())
                    .unwrap()
                    .effective,
                "{} snapshot={snapshot}",
                case["name"]
            );
            let query = MemberQuery {
                did: peer.long_form.clone(),
                add: member["add"].as_str().unwrap().to_owned(),
                generation: 0,
            };
            let log = json!({"chain":chain,"events":events});
            for warm in [true, false] {
                let log = log.clone();
                let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
                if warm {
                    resolver.deny_set(&did).unwrap();
                }
                assert!(resolver.member(&did, &query).is_err());
                assert!(resolver.member_historic(&did, &query).is_err());
            }
            let parent = if snapshot {
                epoch.clone()
            } else {
                try_digest_of(&rev["event"]).unwrap()
            };
            let mut late = Vec::new();
            for kind in ["ren", "rmv", "rev"] {
                let mut event = json!({"v":1,"t":kind,"crit":true,"i":did,"g":0,"e":epoch,"p":[parent],"by":member["add"]});
                if kind == "rev" {
                    event["x"] = json!("did:key:unrelated");
                } else {
                    event["add"] = member["add"].clone();
                    if kind == "ren" {
                        event["lease"] = json!(2100000000);
                    }
                }
                let sig = kokuin_crypto::sign_ed25519(
                    &[1; 32],
                    canonical::stringify(&event).unwrap().as_bytes(),
                )
                .unwrap();
                late.push(json!({"event":event,"sigs":[base64url::encode(&sig)]}));
            }
            let rmv = signed(
                json!({"v":1,"t":"rmv","crit":true,"i":did,"g":0,"e":epoch,"p":[parent],"add":member["add"]}),
            );
            let mut events = events;
            events.extend(late.clone());
            events.push(rmv);
            let initial = fold_log(&did, &json!({"chain":chain,"events":[]})).unwrap();
            let detail =
                fold_epoch_detailed(&did, &initial.states, &events, None, Default::default())
                    .unwrap();
            for event in late {
                assert_eq!(
                    detail
                        .reasons
                        .get(&try_digest_of(&event["event"]).unwrap())
                        .map(String::as_str),
                    Some("signer is denied in the causal state")
                );
            }
            let log = json!({"chain":chain,"events":events});
            for warm in [true, false] {
                let log = log.clone();
                let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
                if warm {
                    resolver.deny_set(&did).unwrap();
                }
                assert!(resolver.member_historic(&did, &query).is_err());
            }
        }
    }
}
