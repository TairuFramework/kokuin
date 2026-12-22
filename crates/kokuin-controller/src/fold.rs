use std::collections::HashSet;

use serde_json::Value;

use crate::canonical::{digest_of, is_canonicalizable};
use crate::epoch::{EpochLimits, fold_epoch_with_targets};
use crate::events::{MemberEntry, key_list, verify_inception, verify_reset, verify_rotate};
use crate::js::{is_safe_integer, js_string, prop, prop_is, strict_eq_number, to_number};
use crate::limits::MAX_LOG_EVENTS;
use crate::log::{
    ControllerLog, LOG_TOO_LARGE, MALFORMED_LOG, has_only_wire_fields, snapshot_entries,
};
use crate::members::{
    KeyTargets, MemberDocuments, ROTATE_NEEDS_SNAPSHOT, RootKeySet, WireSnapshot, validate_snapshot,
};
use crate::ordered::{OrderedMap, OrderedSet};

pub const RESET_HAS_TOMBSTONES: &str = "reset must not carry removed incarnations";
pub const TOO_MANY_UNKNOWN_EVENTS: &str = "too many unknown events";
pub const MAX_SKIPPED_SLACK: usize = 8;
const MALFORMED_EVENT: &str = "malformed event";

pub(crate) const RESET_SEQUENCE: &str = "reset must restart the sequence";

pub(crate) const PREVIOUS_DIGEST: &str = "event does not chain to the previous digest";

pub(crate) const SEQUENCE_GAP: &str = "sequence gap";

#[derive(Clone, Debug, PartialEq)]
pub struct MemberState {
    pub entry: MemberEntry,
    pub removed: bool,
    pub effective: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgreementRecord {
    pub key_generation: f64,
    pub key_seq: f64,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyState {
    pub did: String,
    pub generation: f64,
    pub seq: f64,
    pub key_generation: f64,
    pub key_seq: f64,
    pub keys: Vec<String>,
    pub agreement: Vec<String>,
    pub agreement_history: Vec<AgreementRecord>,
    pub next: Vec<String>,
    pub recovery: String,
    pub deny: OrderedSet,
    pub documents: MemberDocuments,
    pub members: OrderedMap<MemberState>,
    pub tombstones: OrderedMap<MemberEntry>,
    pub epoch: String,
    pub saturated: bool,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldFailure {
    pub reason: String,
    pub index: i64,
}

impl FoldFailure {
    pub(crate) fn new(reason: impl Into<String>, index: i64) -> Self {
        Self {
            reason: reason.into(),
            index,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Folded {
    pub states: Vec<KeyState>,
    pub head: KeyState,
    pub applied: Vec<String>,
    pub pending: usize,
    pub rejected: usize,
}

pub type FoldOutcome = Result<Folded, FoldFailure>;

fn is_signed_event_shape(value: &Value) -> bool {
    let Some(event) = prop(value, "event") else {
        return false;
    };
    if !matches!(event, Value::Object(_) | Value::Array(_)) {
        return false;
    }
    match prop(value, "sigs") {
        Some(Value::Array(sigs)) if sigs.iter().all(Value::is_string) => {}
        _ => return false,
    }
    if !matches!(prop(value, "recoveryKey"), None | Some(Value::String(_))) {
        return false;
    }
    is_canonicalizable(event)
}

fn sigs_of(signed: &Value) -> &[Value] {
    prop(signed, "sigs")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn nullish(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null))
}

enum Step {
    State(KeyState),
    Skipped(KeyState),
}

fn step_event(
    did: &str,
    inception: &Value,
    signed: &Value,
    prior: &KeyState,
    chain: &[KeyState],
    targets: &mut KeyTargets,
) -> Result<Step, String> {
    if !is_signed_event_shape(signed) {
        return Err(MALFORMED_EVENT.into());
    }
    let Some(event) = prop(signed, "event") else {
        return Err(MALFORMED_EVENT.into());
    };
    if !prop_is(event, "i", did) {
        return Err("event names a different controller".into());
    }

    if prop_is(event, "t", "rot") {
        return rotate(did, inception, signed, prior, chain, targets).map(Step::State);
    }

    if !prop_is(event, "p", &prior.digest) {
        return Err(PREVIOUS_DIGEST.into());
    }
    let crit = prop(event, "crit");
    if crit != Some(&Value::Bool(false)) {
        let t = js_string(prop(event, "t"));
        return Err(if crate::js::truthy(crit) {
            format!("unknown critical event type: {t}")
        } else {
            format!("unknown event type with no criticality flag: {t}")
        });
    }
    if !strict_eq_number(prop(event, "g"), prior.generation)
        || !strict_eq_number(prop(event, "s"), prior.seq + 1.0)
    {
        return Err(SEQUENCE_GAP.into());
    }
    Ok(Step::Skipped(prior.clone()))
}

fn rotate(
    did: &str,
    inception: &Value,
    signed: &Value,
    prior: &KeyState,
    chain: &[KeyState],
    targets: &mut KeyTargets,
) -> Result<KeyState, String> {
    let event = prop(signed, "event").ok_or(MALFORMED_EVENT)?;
    let sigs = sigs_of(signed);
    let g = prop(event, "g");
    let is_reset = to_number(g) > prior.generation;

    if is_reset {
        if !is_safe_integer(g) || g.and_then(Value::as_f64).is_none_or(|g| g < 1.0) {
            return Err("invalid reset".into());
        }
        if prop(event, "u").is_some() {
            return Err(RESET_HAS_TOMBSTONES.into());
        }
        if !strict_eq_number(prop(event, "s"), 0.0) {
            return Err(RESET_SEQUENCE.into());
        }
        if !verify_reset(event, sigs, prop(signed, "recoveryKey"), inception) {
            return Err("invalid reset".into());
        }
    } else {
        if !prop_is(event, "p", &prior.digest) {
            return Err(PREVIOUS_DIGEST.into());
        }
        if !strict_eq_number(g, prior.generation)
            || !strict_eq_number(prop(event, "s"), prior.seq + 1.0)
        {
            return Err(SEQUENCE_GAP.into());
        }
        if !verify_rotate(event, sigs, &prior.digest, &prior.next) {
            return Err("invalid rotate".into());
        }
    }

    let keys = key_list(prop(event, "k")).unwrap_or_default();
    let agreement = key_list(prop(event, "ka")).unwrap_or_default();
    let next = key_list(prop(event, "n")).unwrap_or_default();
    let m = prop(event, "m");
    let d = prop(event, "d");
    if !is_reset && (nullish(m) || nullish(d)) {
        return Err(ROTATE_NEEDS_SNAPSHOT.into());
    }
    let u = prop(event, "u");
    if u.is_some() && (nullish(m) || nullish(d)) {
        return Err(ROTATE_NEEDS_SNAPSHOT.into());
    }
    let empty_list = Value::Array(Vec::new());
    let wire = if nullish(m) {
        WireSnapshot {
            members: Some(&empty_list),
            removed: None,
            deny: Some(&empty_list),
        }
    } else {
        WireSnapshot {
            members: m,
            removed: u,
            deny: if nullish(d) { Some(&empty_list) } else { d },
        }
    };

    let mut generation_keys: HashSet<String> = keys.iter().chain(&agreement).cloned().collect();
    let mut commitments: HashSet<String> = next.iter().cloned().collect();
    if !is_reset {
        for state in chain
            .iter()
            .filter(|state| state.generation == prior.generation)
        {
            generation_keys.extend(state.keys.iter().chain(&state.agreement).cloned());
            commitments.extend(state.next.iter().cloned());
        }
    }
    let tombstones: HashSet<String> = if is_reset {
        HashSet::new()
    } else {
        let generation_targets: HashSet<String> = generation_keys
            .iter()
            .map(|key| targets.target(key))
            .collect();
        prior
            .deny
            .iter()
            .filter(|entry| generation_targets.contains(*entry))
            .cloned()
            .collect()
    };
    let root = RootKeySet {
        keys: generation_keys,
        commitments,
        recovery: prior.recovery.clone(),
    };
    let documents = if is_reset {
        MemberDocuments::default()
    } else {
        prior.documents.clone()
    };
    let snapshot =
        validate_snapshot(&wire, &root, &tombstones, documents).map_err(str::to_owned)?;

    let deny: OrderedSet = snapshot.deny.iter().cloned().collect();
    if let Some(target) = snapshot.deny.iter().find(|target| {
        keys.iter()
            .chain(&agreement)
            .any(|key| targets.target(key) == **target)
            || next.iter().any(|digest| format!("#{digest}") == **target)
            || format!("#{}", prior.recovery) == **target
    }) {
        let key = keys
            .iter()
            .chain(&agreement)
            .find(|key| targets.target(key) == **target)
            .unwrap_or(target);
        return Err(format!("rotate establishes a denied key: {key}"));
    }

    let mut members = OrderedMap::new();
    for entry in snapshot.members {
        let denied = kokuin_token::document_denied(&deny, &entry.did);
        members.insert(
            entry.add.clone(),
            MemberState {
                entry,
                removed: false,
                effective: !denied,
            },
        );
    }
    let mut member_tombstones = OrderedMap::new();
    for entry in snapshot.removed {
        member_tombstones.insert(entry.add.clone(), entry);
    }

    let generation = g.and_then(Value::as_f64).unwrap_or(f64::NAN);
    let seq = prop(event, "s").and_then(Value::as_f64).unwrap_or(f64::NAN);
    let digest = digest_of(event);
    let mut agreement_history = prior.agreement_history.clone();
    agreement_history.extend(agreement.iter().map(|key| AgreementRecord {
        key_generation: generation,
        key_seq: if is_reset { 0.0 } else { prior.key_seq + 1.0 },
        key: key.clone(),
    }));
    Ok(KeyState {
        did: did.to_owned(),
        generation,
        seq,
        key_generation: generation,
        key_seq: if is_reset { 0.0 } else { prior.key_seq + 1.0 },
        keys,
        agreement,
        agreement_history,
        next,
        recovery: prior.recovery.clone(),
        deny,
        documents: snapshot.documents,
        members,
        tombstones: member_tombstones,
        epoch: digest.clone(),
        saturated: false,
        digest,
    })
}

fn init_fold(did: &str, events: &[Value]) -> Result<KeyState, FoldFailure> {
    let Some(first) = events.first() else {
        return Err(FoldFailure::new("empty log", 0));
    };
    if !is_signed_event_shape(first) {
        return Err(FoldFailure::new(MALFORMED_EVENT, 0));
    }
    let event = prop(first, "event").unwrap_or(&Value::Null);
    if !prop_is(event, "t", "icp") {
        return Err(FoldFailure::new("first event must be an inception", 0));
    }
    if !verify_inception(event, sigs_of(first), did) {
        return Err(FoldFailure::new("invalid inception", 0));
    }
    let (Some(generation), Some(seq)) = (
        prop(event, "g").and_then(Value::as_f64),
        prop(event, "s").and_then(Value::as_f64),
    ) else {
        return Err(FoldFailure::new("invalid inception", 0));
    };
    let digest = digest_of(event);
    Ok(KeyState {
        did: did.to_owned(),
        generation,
        seq,
        key_generation: generation,
        key_seq: 0.0,
        keys: key_list(prop(event, "k")).unwrap_or_default(),
        agreement: key_list(prop(event, "ka")).unwrap_or_default(),
        agreement_history: key_list(prop(event, "ka"))
            .unwrap_or_default()
            .into_iter()
            .map(|key| AgreementRecord {
                key_generation: generation,
                key_seq: 0.0,
                key,
            })
            .collect(),
        next: key_list(prop(event, "n")).unwrap_or_default(),
        recovery: prop(event, "r")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        deny: OrderedSet::new(),
        documents: MemberDocuments::default(),
        members: OrderedMap::new(),
        tombstones: OrderedMap::new(),
        epoch: digest.clone(),
        saturated: false,
        digest,
    })
}

pub(crate) fn fold_chain(did: &str, events: &[Value]) -> Result<Vec<KeyState>, FoldFailure> {
    fold_chain_with_targets(did, events, &mut KeyTargets::default())
}

fn fold_chain_with_targets(
    did: &str,
    events: &[Value],
    targets: &mut KeyTargets,
) -> Result<Vec<KeyState>, FoldFailure> {
    if !events.iter().all(has_only_wire_fields) {
        return Err(FoldFailure::new(MALFORMED_LOG, 0));
    }
    let first = init_fold(did, events)?;
    let inception = prop(&events[0], "event").cloned().unwrap_or(Value::Null);
    let mut states = vec![first];
    let mut understood = 1usize;
    let mut skipped = 0usize;
    for (i, signed) in events.iter().enumerate().skip(1) {
        let prior = &states[i - 1];
        match step_event(did, &inception, signed, prior, &states, targets) {
            Err(reason) => return Err(FoldFailure::new(reason, i as i64)),
            Ok(Step::Skipped(state)) => {
                skipped += 1;
                if skipped > understood + MAX_SKIPPED_SLACK {
                    return Err(FoldFailure::new(TOO_MANY_UNKNOWN_EVENTS, i as i64));
                }
                states.push(state);
            }
            Ok(Step::State(state)) => {
                understood += 1;
                states.push(state);
            }
        }
    }
    Ok(states)
}

pub(crate) fn fold_chain_only(did: &str, chain: &[Value]) -> Result<Vec<KeyState>, FoldFailure> {
    if !chain.iter().all(has_only_wire_fields) {
        return Err(FoldFailure::new(MALFORMED_LOG, 0));
    }
    fold_chain(did, &snapshot_entries(chain))
}

pub fn fold_log(did: &str, input: &Value) -> FoldOutcome {
    let Some(log) = ControllerLog::from_value(input) else {
        return Err(FoldFailure::new(MALFORMED_LOG, 0));
    };
    fold_controller_log(did, &log)
}

pub fn fold_controller_log(did: &str, log: &ControllerLog) -> FoldOutcome {
    if !log.has_only_wire_fields() {
        return Err(FoldFailure::new(MALFORMED_LOG, 0));
    }
    if log.events.len() > MAX_LOG_EVENTS {
        return Err(FoldFailure::new(LOG_TOO_LARGE, -1));
    }
    let log = log.snapshot();
    let mut targets = KeyTargets::default();
    let states = fold_chain_with_targets(did, &log.chain, &mut targets)?;
    let detail = fold_epoch_with_targets(
        did,
        &states,
        &log.events,
        None,
        EpochLimits::default(),
        &mut targets,
    )
    .map_err(|reason| FoldFailure::new(reason, -1))?;
    Ok(Folded {
        states,
        head: detail.head,
        applied: detail.applied,
        pending: detail.pending,
        rejected: detail.rejected,
    })
}

pub fn key_state_at(outcome: &FoldOutcome, position: usize) -> Option<&KeyState> {
    outcome.as_ref().ok()?.states.get(position)
}

#[cfg(test)]
mod work_tests {
    use super::*;

    #[test]
    fn retained_members_stay_effective_with_multiple_unrelated_denials() {
        use crate::keys::encode_key;
        use kokuin_crypto::{AgreementAlgorithm, Algorithm, composite};
        use kokuin_token::KeyAlgorithm;
        use serde_json::json;
        use sozai_codec::base64url;

        let key = encode_key(
            KeyAlgorithm::Signature(Algorithm::Composite),
            &composite::public_key(&[7; 64]),
        );
        let agreement = encode_key(
            KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
            &kokuin_crypto::xwing::xwing_derive_key_pair(&[1; 32])
                .unwrap()
                .1,
        );
        let member_key = encode_key(KeyAlgorithm::Signature(Algorithm::Ed25519), &[11; 32]);
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../packages/token/test/fixtures/multi-key-documents.json"
        ))
        .unwrap();
        let mut doc = fixtures[0]["doc"].clone();
        doc["verificationMethod"][0]["publicKeyMultibase"] = json!(member_key);
        let peer = kokuin_token::peer4::encode(&doc).unwrap();
        let sign = |event: Value| {
            let signature = composite::sign(
                &[7; 64],
                crate::canonical::canonical_text(&event).unwrap().as_bytes(),
            );
            json!({"event":event, "sigs":[base64url::encode(&signature)]})
        };
        let inception = sign(json!({"v":1,"t":"icp","crit":true,"g":0,"s":0,
            "k":[key],"kt":1,"n":[digest_of(&json!(key))],"nt":1,"r":digest_of(&json!(key)),"ka":[agreement]}));
        let did = crate::events::did_from_inception(&inception["event"]);
        let mut chain = vec![inception];
        for sequence in 1..=8 {
            let member_did = if sequence == 1 {
                &peer.long_form
            } else {
                &peer.short_form
            };
            chain.push(sign(
                json!({"v":1,"t":"rot","crit":true,"i":did,"g":0,"s":sequence,
                "p":digest_of(&chain.last().unwrap()["event"]),"k":[key],"kt":1,
                "n":[digest_of(&json!(key))],"nt":1,"ka":[agreement],
                "m":[{"did":member_did,"key":member_key,"add":digest_of(&json!(11)),"lease":1000}],
                "d":["did:key:unrelated-a","did:key:unrelated-b","did:key:unrelated-c"]}),
            ));
        }
        let epoch = digest_of(&chain.last().unwrap()["event"]);
        let revoke = sign(json!({"v":1,"t":"rev","crit":true,"i":did,"g":0,
            "e":epoch,"p":[epoch],"x":"did:key:another-denial"}));
        crate::events::TARGET_WORK.with_borrow_mut(Vec::clear);
        let folded = fold_log(&did, &json!({"chain":chain,"events":[revoke]})).unwrap();
        assert!(folded.head.members.values().all(|member| member.effective));
        crate::events::TARGET_WORK.with_borrow(|work| {
            assert_eq!(work.len(), work.iter().collect::<HashSet<_>>().len());
        });
    }

    #[test]
    fn documents_are_shared_until_reset() {
        let vectors: Value = serde_json::from_str(crate::golden::CONTROLLER_VECTORS).unwrap();
        let case = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "documents: reset after short DID")
            .unwrap();
        let input = &case["input"];
        let chain = input["log"]["chain"].as_array().unwrap();
        let states = fold_chain(input["did"].as_str().unwrap(), chain).unwrap();
        let short = chain[2]["event"]["m"][0]["did"].as_str().unwrap();
        let long = chain[1]["event"]["m"][0]["did"].as_str().unwrap();
        assert!(states[0].documents.is_empty());
        let first = &states[1].documents;
        assert_eq!(first.len(), 1);
        assert_eq!(first.get(short).unwrap().as_ref(), long);
        assert!(std::sync::Arc::ptr_eq(first, &states[2].documents));
        let reset = &states[3].documents;
        assert!(!std::sync::Arc::ptr_eq(first, reset));
        assert_eq!(reset.len(), 1);
        assert_eq!(reset.get(short).unwrap().as_ref(), long);
    }

    #[test]
    fn target_work_is_linear_for_golden_rotation_histories() {
        let vectors: Value = serde_json::from_str(crate::golden::CONTROLLER_VECTORS).unwrap();
        let mut checked_empty = 0;
        let mut checked_denied = 0;
        for case in vectors["cases"].as_array().unwrap() {
            let input = &case["input"];
            let Some(chain) = input["log"]["chain"].as_array() else {
                continue;
            };
            if chain.len() < 3 {
                continue;
            }
            let Some(did) = input["did"].as_str() else {
                continue;
            };
            crate::events::TARGET_WORK.with_borrow_mut(Vec::clear);
            if fold_chain(did, chain).is_err() {
                continue;
            }
            crate::events::TARGET_WORK.with_borrow(|work| {
                let distinct: HashSet<_> = work.iter().collect();
                assert_eq!(work.len(), distinct.len(), "{}", case["name"]);
            });
            if chain.iter().any(|signed| {
                signed["event"]["d"]
                    .as_array()
                    .is_some_and(|deny| !deny.is_empty())
            }) {
                checked_denied += 1;
            } else {
                checked_empty += 1;
            }
        }
        assert!(checked_empty > 0);
        assert!(checked_denied > 0);
    }
}
