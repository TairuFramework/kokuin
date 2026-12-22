use std::collections::HashSet;
use std::sync::Arc;

use kokuin_controller::{
    ControllerError, ControllerLog, ControllerResolver, EpochLimits, FoldOutcome, KeyState,
    LogStore, MemoryLogStore, authoritative_log, deny_set_from, fold_epoch_detailed, fold_log,
    subject_revoke_indices,
};
use kokuin_token::{
    DIDMethodResolver, MemberQuery, ResolveIssuerHeader, TokenError, VerifyOptions, verify_token,
};
use serde_json::{Value, json};
use sozai_json::canonical;

const VECTORS: &str = kokuin_controller::golden::CONTROLLER_VECTORS;
const CONTEXT: &str = "Controller resolver";

struct Case {
    name: String,
    input: Value,
    expected: Value,
}

fn load() -> Vec<Case> {
    let file: Value = serde_json::from_str(VECTORS).expect("golden file is JSON");
    assert_eq!(file["version"], json!(1), "golden format version");
    let cases: Vec<Case> = file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|case| Case {
            name: case["name"].as_str().expect("name").to_owned(),
            input: case["input"].clone(),
            expected: case["expected"].clone(),
        })
        .collect();
    let names: HashSet<&str> = cases.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(names.len(), cases.len(), "duplicate case names");
    cases
}

fn str_of<'a>(input: &'a Value, key: &str) -> Result<&'a str, String> {
    input[key]
        .as_str()
        .ok_or_else(|| format!("input.{key} is not a string"))
}

fn limits(input: &Value) -> EpochLimits {
    match input["limits"]["MAX_EPOCH_EVENTS"].as_u64() {
        Some(max) => EpochLimits {
            max_epoch_events: max as usize,
        },
        None => EpochLimits::default(),
    }
}

fn controller_error(error: &ControllerError) -> Value {
    if let Some(reason) = error.reason() {
        return json!({ "reason": reason.name, "message": error.to_string() });
    }
    json!({ "error": error.name(), "message": error.message() })
}

fn token_error(error: &TokenError) -> Value {
    if let Some(reason) = error.reason() {
        return json!({ "reason": reason.name, "message": error.to_string() });
    }
    json!({ "error": error.name(), "message": error.to_string() })
}

fn state(state: &KeyState) -> Value {
    json!({
        "did": state.did,
        "gen": state.generation,
        "seq": state.seq,
        "keyGen": state.key_generation,
        "keySeq": state.key_seq,
        "keys": state.keys,
        "agreement": state.agreement,
        "agreementHistory": state.agreement_history.iter().map(|record| json!({
            "keyGen": record.key_generation, "keySeq": record.key_seq, "key": record.key
        })).collect::<Vec<_>>(),
        "next": state.next,
        "recovery": state.recovery,
        "deny": state.deny.iter().collect::<Vec<_>>(),
        "members": state.members.values().map(|member| json!({
            "did": member.entry.did,
            "key": member.entry.key,
            "add": member.entry.add,
            "lease": member.entry.lease,
            "removed": member.removed,
            "effective": member.effective,
        })).collect::<Vec<_>>(),
        "tombstones": state.tombstones.values().map(|entry| json!({
            "did": entry.did,
            "key": entry.key,
            "add": entry.add,
            "lease": entry.lease,
        })).collect::<Vec<_>>(),
        "epoch": state.epoch,
        "saturated": state.saturated,
        "digest": state.digest,
    })
}

fn fold(outcome: &FoldOutcome) -> Value {
    match outcome {
        Err(failure) => json!({ "ok": false, "reason": failure.reason, "index": failure.index }),
        Ok(folded) => json!({
            "ok": true,
            "states": folded.states.iter().map(state).collect::<Vec<_>>(),
            "head": state(&folded.head),
            "applied": folded.applied,
            "pending": folded.pending,
            "rejected": folded.rejected,
        }),
    }
}

fn fold_case(input: &Value) -> Result<Value, String> {
    Ok(fold(&fold_log(str_of(input, "did")?, &input["log"])))
}

fn array(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

fn epoch_case(input: &Value) -> Result<Value, String> {
    let did = str_of(input, "did")?;
    let chain = fold_log(did, &json!({ "chain": input["chain"], "events": [] }))
        .map_err(|failure| format!("chain does not fold: {}", failure.reason))?;
    let trusted = input.get("trusted").map(array);
    let detail = fold_epoch_detailed(
        did,
        &chain.states,
        &array(&input["events"]),
        trusted.as_deref(),
        limits(input),
    );
    Ok(match detail {
        Err(reason) => json!({ "ok": false, "reason": reason }),
        Ok(detail) => {
            let mut reasons: Vec<(&String, &String)> = detail.reasons.iter().collect();
            reasons.sort();
            json!({
                "ok": true,
                "head": state(&detail.head),
                "applied": detail.applied,
                "pending": detail.pending,
                "rejected": detail.rejected,
                "reasons": reasons.iter().map(|(digest, reason)| json!([digest, reason])).collect::<Vec<_>>(),
                "authentic": detail.applied.iter().filter_map(|digest| {
                    detail.authentic.get(digest).map(|copy| json!([digest, copy["sigs"]]))
                }).collect::<Vec<_>>(),
            })
        }
    })
}

fn seen(input: &Value) -> Result<Option<ControllerLog>, String> {
    match input.get("seen") {
        None => Ok(None),
        Some(value) => ControllerLog::from_value(value)
            .map(Some)
            .ok_or_else(|| "input.seen is not a log".into()),
    }
}

fn authoritative_case(input: &Value) -> Result<Value, String> {
    let did = str_of(input, "did")?;
    let seen = seen(input)?;
    let expanded;
    let loaded = if let Some(count) = input["eventCount"].as_u64() {
        expanded = json!({"chain": [], "events": vec![Value::Null; count as usize]});
        &expanded
    } else {
        &input["loaded"]
    };
    Ok(
        match authoritative_log(did, loaded, seen.as_ref(), CONTEXT, limits(input)) {
            Ok(settled) => {
                json!({ "log": settled.log.to_value(), "result": fold(&Ok(settled.result)) })
            }
            Err(error) => controller_error(&error),
        },
    )
}

fn resolver(input: &Value, history: bool) -> Result<ControllerResolver, String> {
    let logs = input["logs"].clone();
    let mut resolver =
        ControllerResolver::new(Box::new(move |did: &str| Ok(logs.get(did).cloned())))
            .with_limits(limits(input));
    if history {
        let store = Arc::new(MemoryLogStore::default());
        if let Some(seen) = seen(input)? {
            assert!(store.put(str_of(input, "did")?, seen));
        }
        resolver = resolver.with_history(store);
    }
    Ok(resolver)
}

fn hex_key(alg: &str, public_key: &[u8]) -> Value {
    json!({ "alg": alg, "publicKey": hex::encode(public_key) })
}

fn header(call: &Value) -> ResolveIssuerHeader {
    ResolveIssuerHeader {
        kid: call["header"]
            .get("kid")
            .filter(|kid| !kid.is_null())
            .cloned(),
    }
}

fn member(call: &Value) -> Result<MemberQuery, String> {
    let member = &call["member"];
    Ok(MemberQuery {
        did: str_of(member, "did")?.to_owned(),
        add: str_of(member, "add")?.to_owned(),
        generation: member["gen"].as_u64().ok_or("member.gen")?,
    })
}

fn resolve_case(input: &Value) -> Result<Value, String> {
    let did = str_of(input, "did")?;
    let resolver = resolver(input, true)?;
    let call = &input["call"];
    let answer: Result<Value, ControllerError> = match str_of(call, "method")? {
        "resolve" => resolver
            .signing_key(did, &header(call), false)
            .map(|key| hex_key(key.alg.as_str(), &key.public_key)),
        "resolveHistoric" => resolver
            .signing_key(did, &header(call), true)
            .map(|key| hex_key(key.alg.as_str(), &key.public_key)),
        "resolveDenySet" => resolver
            .deny_set(did)
            .map(|deny| json!({ "deny": deny.into_iter().collect::<Vec<_>>() })),
        "resolveAgreementKey" => resolver.agreement_keys(did).map(|keys| {
            json!({ "keys": keys.iter().map(|key| hex_key("X-Wing", &key.public_key)).collect::<Vec<_>>() })
        }),
        "resolveMember" => resolver.member(did, &member(call)?).map(|member| {
            json!({ "leafKey": hex_key(member.leaf_key.alg.as_str(), &member.leaf_key.public_key), "authorityKey": hex_key(member.authority_key.alg.as_str(), &member.authority_key.public_key), "lease": member.lease })
        }),
        "resolveMemberHistoric" => resolver.member_historic(did, &member(call)?).map(|historic| {
            json!({
                "leafKey": hex_key(historic.member.leaf_key.alg.as_str(), &historic.member.leaf_key.public_key), "authorityKey": hex_key(historic.member.authority_key.alg.as_str(), &historic.member.authority_key.public_key),
                "lease": historic.member.lease,
                "removed": historic.removed,
            })
        }),
        other => return Err(format!("unknown method {other}")),
    };
    Ok(answer.unwrap_or_else(|error| controller_error(&error)))
}

fn token_case(input: &Value) -> Result<Value, String> {
    let resolver = resolver(input, false)?;
    let methods: [&dyn DIDMethodResolver; 1] = [&resolver];
    let options = VerifyOptions {
        methods: &methods,
        historic: input["historic"].as_bool().unwrap_or(false),
        ..VerifyOptions::default()
    };
    Ok(
        match verify_token(
            str_of(input, "token")?,
            kokuin_token::KeyPurpose::Authority,
            &options,
        ) {
            Ok(verified) => json!({
                "verified": true,
                "publicKey": hex::encode(&verified.public_key),
                "payload": verified.payload,
            }),
            Err(error) => token_error(&error),
        },
    )
}

fn subject_revoke_case(input: &Value) -> Result<Value, String> {
    Ok(json!(subject_revoke_indices(
        str_of(input, "did")?,
        &array(&input["chain"]),
        str_of(input, "subject")?,
    )))
}

fn run(case: &Case) -> Result<Value, String> {
    let input = &case.input;
    match str_of(input, "kind")? {
        "fold" => fold_case(input),
        "epoch" => epoch_case(input),
        "authoritative" => authoritative_case(input),
        "resolve" => resolve_case(input),
        "token" => token_case(input),
        "subjectRevoke" => subject_revoke_case(input),
        other => Err(format!("no runner for kind {other}")),
    }
}

fn same(actual: &Value, expected: &Value) -> bool {
    match (canonical::stringify(actual), canonical::stringify(expected)) {
        (Ok(actual), Ok(expected)) => actual == expected,
        _ => false,
    }
}

#[test]
fn golden_controller() {
    let cases = load();
    assert_eq!(cases.len(), 127, "case count");
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| match run(case) {
            Ok(actual) if same(&actual, &case.expected) => None,
            Ok(actual) => Some(format!(
                "{}: expected {}, got {actual}",
                case.name, case.expected
            )),
            Err(why) => Some(format!("{}: {why}", case.name)),
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} golden cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn deny_set_from_is_public() {
    let case = load()
        .into_iter()
        .find(|case| case.name == "fold: chain with the peer epoch")
        .expect("peer epoch case");
    let folded =
        fold_log(case.input["did"].as_str().expect("did"), &case.input["log"]).expect("folds");
    let denied = deny_set_from(&folded.head);
    assert!(denied.contains(&kokuin_controller::key_target("zSomeRetiredKey")));
    let epoch = &case.input["log"]["events"];
    let revoked = epoch
        .as_array()
        .unwrap()
        .iter()
        .find(|event| {
            event["event"]["t"] == "rev"
                && event["event"]["x"]
                    .as_str()
                    .is_some_and(|target| target.starts_with("did:peer:4"))
        })
        .unwrap();
    assert!(denied.contains(revoked["event"]["x"].as_str().unwrap()));
}

#[test]
fn unknown_fields_fail_at_log_admission() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/unknown-fields.json"
    ))
    .unwrap();
    let did = fixture["did"].as_str().unwrap();
    assert!(fold_log(did, &fixture["log"]).is_ok());
    for path in fixture["paths"].as_array().unwrap() {
        let mut log = fixture["log"].clone();
        let mut target = &mut log;
        for key in path.as_array().unwrap() {
            target = match key.as_str() {
                Some(key) => &mut target[key],
                None => &mut target[key.as_u64().unwrap() as usize],
            };
        }
        target["unknown"] = json!(true);
        let typed = ControllerLog {
            chain: log["chain"].as_array().unwrap().clone(),
            events: log["events"].as_array().unwrap().clone(),
        };
        if !path.as_array().unwrap().is_empty() {
            let store = MemoryLogStore::default();
            assert!(!store.put(did, typed.clone()), "{path}");
            let error = store.merge(did, &mut |_| Ok(typed.clone())).unwrap_err();
            assert_eq!(error.name(), "Error", "{path}");
            assert_eq!(error.message(), "malformed log", "{path}");
            assert_eq!(store.get(did), None);
            let valid = ControllerLog::from_value(&fixture["log"]).unwrap();
            assert!(store.put(did, valid.clone()));
            let error = store.merge(did, &mut |_| Ok(typed.clone())).unwrap_err();
            assert_eq!(error.message(), "malformed log", "{path}");
            assert_eq!(store.get(did), Some(valid));
            assert_eq!(
                kokuin_controller::fold_controller_log(did, &typed)
                    .unwrap_err()
                    .reason,
                "malformed log"
            );
        }
        if path[0] == "chain" {
            assert!(
                matches!(
                    kokuin_controller::resolve_branches(did, std::slice::from_ref(&typed.chain)),
                    kokuin_controller::ResolveResult::Failed { .. }
                ),
                "{path}"
            );
        }
        if path[0] == "events" {
            let chain = fold_log(did, &json!({ "chain": typed.chain, "events": [] })).unwrap();
            for trusted in [false, true] {
                let events: &[Value] = if trusted { &[] } else { &typed.events };
                let held = trusted.then_some(typed.events.as_slice());
                assert_eq!(
                    fold_epoch_detailed(did, &chain.states, events, held, EpochLimits::default())
                        .unwrap_err(),
                    "malformed log",
                    "{path}"
                );
            }
        }
        assert!(ControllerLog::from_value(&log).is_none(), "{path}");
        let failure = fold_log(did, &log).unwrap_err();
        assert_eq!(
            (failure.reason.as_str(), failure.index),
            ("malformed log", 0),
            "{path}"
        );
        let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
        let error = resolver.deny_set(did).unwrap_err();
        assert_eq!(error.name(), "Error");
        assert_eq!(
            error.message(),
            format!("Controller resolver: invalid log for {did}: malformed log at event 0")
        );
    }
}

#[test]
fn negative_zero_fails_at_log_admission() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/unknown-fields.json"
    ))
    .unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/negative-zero.json"
    ))
    .unwrap();
    let did = fixture["did"].as_str().unwrap();
    assert!(ControllerLog::from_value(&fixture["log"]).is_some());
    assert!(fold_log(did, &fixture["log"]).is_ok());
    for case in cases.as_array().unwrap() {
        let path = case["path"].as_array().unwrap();
        let mut log = fixture["log"].clone();
        let entry = &mut log[path[0].as_str().unwrap()][path[1].as_u64().unwrap() as usize];
        entry["event"]["t"] = case["type"].clone();
        let event = entry["event"].as_object_mut().unwrap();
        match case["type"].as_str().unwrap() {
            "nop" => {
                for key in ["k", "ka", "n", "kt", "nt", "r"] {
                    event.remove(key);
                }
            }
            "ren" => {
                event.remove("did");
                event.remove("key");
                event.insert("add".into(), json!("zAdd"));
            }
            "rmv" => {
                event.remove("x");
                event.insert("add".into(), json!("zAdd"));
            }
            _ => {}
        }
        if path.iter().any(|key| key == "u") {
            entry["event"]["u"] = entry["event"]["m"].clone();
        }
        assert!(
            ControllerLog::from_value(&log).is_some(),
            "{}",
            case["name"]
        );
        let mut target = &mut log;
        for key in path {
            target = match key.as_str() {
                Some(key) => &mut target[key],
                None => &mut target[key.as_u64().unwrap() as usize],
            };
        }
        *target = case
            .get("value")
            .cloned()
            .unwrap_or_else(|| serde_json::from_str("-0").unwrap());
        assert!(
            ControllerLog::from_value(&log).is_none(),
            "{}",
            case["name"]
        );
        let failure = fold_log(did, &log).unwrap_err();
        assert_eq!(
            (failure.reason.as_str(), failure.index),
            ("malformed log", 0),
            "{}",
            case["name"]
        );
        let typed = ControllerLog {
            chain: log["chain"].as_array().unwrap().clone(),
            events: log["events"].as_array().unwrap().clone(),
        };
        let failure = kokuin_controller::fold_controller_log(did, &typed).unwrap_err();
        assert_eq!(
            (failure.reason.as_str(), failure.index),
            ("malformed log", 0)
        );
        let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
        let error = resolver.deny_set(did).unwrap_err();
        assert_eq!(error.name(), "Error");
        assert_eq!(
            error.message(),
            format!("Controller resolver: invalid log for {did}: malformed log at event 0")
        );
    }
}

#[test]
fn golden_error_reasons() {
    let expected: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/golden/error-reasons.json"
    ))
    .unwrap();
    for reason in kokuin_controller::error_registry::REASONS {
        assert_eq!(expected[reason.name], reason.code, "{}", reason.name);
    }
}
