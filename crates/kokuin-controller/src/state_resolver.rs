use std::collections::BTreeSet;

use kokuin_token::document::{Relationship, signing_keys_of};
use kokuin_token::{
    MemberQuery, ResolveIssuerHeader, ResolvedAgreementKey, ResolvedHistoricMember, ResolvedMember,
    ResolvedSigningKey, document_denied, normalize_did,
};
use serde_json::Value;

use crate::ControllerError;
use crate::events::key_target;
use crate::fold::{KeyState, MemberState};
use crate::js::number_string;
use crate::keys::{KeyAlgorithm, decode_key, try_decode_key_in};
use crate::policy::{
    CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS, MEMBER_PIN_ALGORITHMS,
};

pub const DID_METHOD: &str = "kokuin";
pub const EPOCH_SATURATED: &str = "controller epoch is saturated";
pub const MEMBER_NOT_EFFECTIVE: &str = "not an effective management member";
pub const MEMBER_NOT_HISTORIC: &str = "not a historic management member";
pub const KEY_REVOKED: &str = "kid names a key the controller has revoked";

#[derive(Clone, Debug, PartialEq)]
pub struct FoldedView {
    pub states: Vec<KeyState>,
    pub head: KeyState,
}

fn target_from_kid(did: &str, kid: Option<&Value>) -> Result<Option<String>, ControllerError> {
    match kid {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(kid)) => match kid.strip_prefix('#') {
            Some(_) => Ok(Some(kid.to_owned())),
            None => Err(ControllerError::key_not_found(format!(
                "Controller {did} kid is not a key fragment: {kid}"
            ))),
        },
        Some(_) => Err(ControllerError::TypeError(
            "kid.startsWith is not a function".into(),
        )),
    }
}

fn head_signing_key(
    did: &str,
    head: &KeyState,
    kid: Option<&Value>,
) -> Result<String, ControllerError> {
    let Some(key) = target_from_kid(did, kid)? else {
        return Err(ControllerError::key_not_found(format!(
            "Controller {did} requires kid"
        )));
    };
    head.keys
        .iter()
        .find(|value| key_target(value) == key)
        .cloned()
        .ok_or_else(|| {
            ControllerError::key_not_found(format!(
                "Controller {did} kid names a key that is not current: {key}"
            ))
        })
}

fn historic_signing_key(
    did: &str,
    view: &FoldedView,
    kid: Option<&Value>,
) -> Result<String, ControllerError> {
    let Some(key) = target_from_kid(did, kid)? else {
        return Err(ControllerError::key_not_found(format!(
            "Controller {did} requires kid"
        )));
    };
    for state in view.states.iter().rev() {
        if state.generation != view.head.generation {
            break;
        }
        if let Some(selected) = state.keys.iter().find(|value| key_target(value) == key) {
            return Ok(selected.clone());
        }
    }
    Err(ControllerError::key_not_found(format!(
        "Controller {did} kid names a key outside the current generation: {key}"
    )))
}

pub fn signing_key_from(
    did: &str,
    view: &FoldedView,
    header: &ResolveIssuerHeader,
    historic: bool,
) -> Result<ResolvedSigningKey, ControllerError> {
    signing_key_from_using(did, view, header, historic, decode_key)
}

pub(crate) fn signing_key_from_using(
    did: &str,
    view: &FoldedView,
    header: &ResolveIssuerHeader,
    historic: bool,
    decode: impl FnOnce(&str) -> Result<(KeyAlgorithm, Vec<u8>), String>,
) -> Result<ResolvedSigningKey, ControllerError> {
    let head = &view.head;
    if head.keys.is_empty() {
        return Err(ControllerError::plain(format!(
            "Controller {did} has no signing key"
        )));
    }
    let kid = header.kid.as_ref();
    let selected = if historic {
        historic_signing_key(did, view, kid)?
    } else {
        head_signing_key(did, head, kid)?
    };
    let target = key_target(&selected);
    if head.deny.contains(&target) {
        return Err(ControllerError::key_not_found(format!(
            "Controller {did} {KEY_REVOKED}: {target}"
        )));
    }
    match decode(&selected).map_err(ControllerError::plain)? {
        (KeyAlgorithm::Signature(alg), public_key)
            if CONTROLLER_SIGNING_ALGORITHMS.contains(&alg) =>
        {
            Ok(ResolvedSigningKey { alg, public_key })
        }
        (alg, _) => Err(ControllerError::plain(format!(
            "Controller {did} signing key is not a signature algorithm: {}",
            alg.as_str()
        ))),
    }
}

pub fn agreement_keys_from(
    did: &str,
    head: &KeyState,
) -> Result<Vec<ResolvedAgreementKey>, ControllerError> {
    let mut keys = Vec::new();
    for value in &head.agreement {
        if head.deny.contains(&key_target(value)) {
            continue;
        }
        match decode_key(value).map_err(ControllerError::plain)? {
            (KeyAlgorithm::Agreement(alg), public_key)
                if CONTROLLER_AGREEMENT_ALGORITHMS.contains(&alg) =>
            {
                keys.push(ResolvedAgreementKey { alg, public_key })
            }
            (alg, _) => {
                return Err(ControllerError::plain(format!(
                    "Controller {did} publishes an unsupported agreement key: {}",
                    alg.as_str()
                )));
            }
        }
    }
    Ok(keys)
}

pub fn deny_set_from(head: &KeyState) -> BTreeSet<String> {
    let mut denied = BTreeSet::new();
    for entry in head.deny.iter() {
        denied.insert(entry.clone());
        denied.insert(normalize_did(entry));
    }
    denied
}

fn lease_seconds(lease: f64) -> u64 {
    lease.max(0.0) as u64
}

fn device_member(
    member: &MemberState,
    refuse: impl Fn(String) -> ControllerError,
) -> Result<ResolvedMember, ControllerError> {
    let decoded = try_decode_key_in(
        &member.entry.key,
        MEMBER_PIN_ALGORITHMS,
        CONTROLLER_AGREEMENT_ALGORITHMS,
    )
    .ok_or_else(|| {
        ControllerError::plain(format!("Unrecognised key encoding: {}", member.entry.key))
    })?;
    match decoded {
        (KeyAlgorithm::Signature(alg), public_key) if MEMBER_PIN_ALGORITHMS.contains(&alg) => {
            let authority_key = signing_keys_of(&member.entry.did, Relationship::AssertionMethod)
                .and_then(|keys| keys.into_iter().next())
                .ok_or_else(|| refuse("missing authority key".into()))?;
            Ok(ResolvedMember {
                leaf_key: ResolvedSigningKey { alg, public_key },
                authority_key,
                lease: lease_seconds(member.entry.lease),
            })
        }
        (alg, _) => Err(refuse(format!(
            "pinned key is not Ed25519: {}",
            alg.as_str()
        ))),
    }
}

pub fn member_from(
    did: &str,
    head: &KeyState,
    query: &MemberQuery,
) -> Result<ResolvedMember, ControllerError> {
    let refuse = |why: String| {
        ControllerError::key_not_found(format!(
            "Controller {did} {} is {MEMBER_NOT_EFFECTIVE}: {why}",
            query.did
        ))
    };
    let generation = query.generation as f64;
    if generation != head.generation {
        return Err(refuse(format!(
            "generation {} is not the current {}",
            number_string(generation),
            number_string(head.generation)
        )));
    }
    let Some(member) = head.members.get(&query.add) else {
        return Err(refuse(format!("no member was added by {}", query.add)));
    };
    if !member.effective {
        return Err(refuse(
            if member.removed { "removed" } else { "denied" }.into(),
        ));
    }
    if normalize_did(&member.entry.did) != normalize_did(&query.did) {
        return Err(refuse(format!("incarnation {} is another DID", query.add)));
    }
    device_member(member, refuse)
}

pub fn historic_member_from(
    did: &str,
    view: &FoldedView,
    query: &MemberQuery,
) -> Result<ResolvedHistoricMember, ControllerError> {
    let refuse = || {
        ControllerError::key_not_found(format!(
            "Controller {did} {} is {MEMBER_NOT_HISTORIC}",
            query.did
        ))
    };
    let generation = query.generation as f64;
    if generation != view.head.generation {
        return Err(refuse());
    }
    let current = view.head.members.get(&query.add);
    if current.is_some_and(|member| !member.removed && !member.effective) {
        return Err(refuse());
    }
    let historic = view.states.iter().rev().find(|state| {
        state.generation == generation
            && (state.members.contains_key(&query.add) || state.tombstones.contains_key(&query.add))
    });
    let tombstone = view
        .head
        .tombstones
        .get(&query.add)
        .or_else(|| historic.and_then(|state| state.tombstones.get(&query.add)));
    let member = match (current, tombstone) {
        (Some(current), _) => current.clone(),
        (None, Some(entry)) => MemberState {
            entry: entry.clone(),
            removed: true,
            effective: false,
        },
        (None, None) => match historic.and_then(|state| state.members.get(&query.add)) {
            Some(member) => member.clone(),
            None => return Err(refuse()),
        },
    };
    if document_denied(&view.head.deny, &member.entry.did) {
        return Err(refuse());
    }
    if !member.removed && !member.effective {
        return Err(refuse());
    }
    if normalize_did(&member.entry.did) != normalize_did(&query.did) {
        return Err(refuse());
    }
    let resolved = device_member(&member, |_| refuse()).map_err(|_| refuse())?;
    Ok(ResolvedHistoricMember {
        member: resolved,
        removed: !current.is_some_and(|member| member.effective),
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveMember {
    pub did: String,
    pub long_form: String,
    pub key: String,
    pub add: String,
    pub lease: f64,
}

pub fn list_members(head: &KeyState, at: f64) -> Vec<EffectiveMember> {
    let mut members: Vec<EffectiveMember> = head
        .members
        .values()
        .filter(|member| member.effective && !member.removed && member.entry.lease > at)
        .map(|member| EffectiveMember {
            did: normalize_did(&member.entry.did),
            long_form: member.entry.did.clone(),
            key: member.entry.key.clone(),
            add: member.entry.add.clone(),
            lease: member.entry.lease,
        })
        .collect();
    members.sort_by(|a, b| a.did.cmp(&b.did));
    members
}
