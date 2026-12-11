use kokuin_token::{
    DIDMethodResolver, MEMBER_PIN_ALGORITHMS, MemberQuery, ResolvedSigningKey, SignatureAlgorithm,
    did_key, find_method_resolver, multibase, peer4,
};
use serde_json::Value;

use crate::CapabilityError;
use crate::audience::assert_audience_not_revoked;
use crate::js::{display, number_string};
use crate::time::assert_time_claims;

pub const DEFAULT_MEMBER_GRANT_LIFETIME: f64 = 43_200.0;

pub const MEMBER_GRANT_NO_RESOLVER: &str =
    "Invalid capability: the subject's method cannot resolve management members";

pub const MEMBER_GRANT_NOT_MEMBER: &str =
    "Invalid capability: issuer is not an effective management member of the subject";

pub const MEMBER_GRANT_KEY_MISMATCH: &str =
    "Invalid capability: issuer does not carry exactly the key the subject pins for the member";

pub const MEMBER_GRANT_PAST_LEASE: &str =
    "Invalid capability: member grant expires after the issuer's lease";

pub const MEMBER_GRANT_TOO_LONG: &str =
    "Invalid capability: member grant lifetime exceeds the maximum";

pub const MEMBER_GRANT_NO_IAT: &str = "Invalid capability: member grant has no iat";

const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

struct MemberClaim<'a> {
    add: &'a str,
    generation: u64,
}

fn member_claim(value: Option<&Value>) -> Option<MemberClaim<'_>> {
    let claim = value?.as_object()?;
    if claim.len() != 2 {
        return None;
    }
    let add = claim.get("add")?.as_str().filter(|add| !add.is_empty())?;
    let g = claim.get("g")?.as_f64()?;
    if g.fract() != 0.0 || !(0.0..=MAX_SAFE_INTEGER).contains(&g) {
        return None;
    }
    Some(MemberClaim {
        add,
        generation: g as u64,
    })
}

fn signing_keys_of(did: &str) -> Option<Vec<(SignatureAlgorithm, Vec<u8>)>> {
    if did.starts_with("did:key:") {
        return did_key::decode(did).ok().map(|key| vec![key]);
    }
    if !peer4::is_peer4(did) || peer4::short_form(did).ok().as_deref() == Some(did) {
        return None;
    }
    let doc = peer4::decode(did, None).ok()?.doc;
    let mut keys = Vec::new();
    for id in doc.authentication() {
        let Some(method) = doc.verification_method(&Value::String(id.to_owned())) else {
            continue;
        };
        if method.encode_utf16().count()
            > did_key::max_encoded_key(kokuin_token::DID_SIGNING_ALGORITHMS)
        {
            continue;
        }
        let Ok(bytes) = multibase::decode(method) else {
            continue;
        };
        if let Some(key) = did_key::algorithm_and_public_key(&bytes) {
            keys.push(key);
        }
    }
    Some(keys)
}

fn carries_exactly(iss: Option<&Value>, pinned: &ResolvedSigningKey) -> bool {
    let Some(keys) = iss.and_then(Value::as_str).and_then(signing_keys_of) else {
        return false;
    };
    match keys.as_slice() {
        [(algorithm, public_key)] if MEMBER_PIN_ALGORITHMS.contains(algorithm) => {
            pinned.alg == *algorithm && *public_key == pinned.public_key
        }
        _ => false,
    }
}

pub(crate) fn assert_member_root(
    payload: &Value,
    time: f64,
    max_lifetime: f64,
    methods: &[&dyn DIDMethodResolver],
) -> Result<(), CapabilityError> {
    let iss = payload.get("iss");
    let sub = payload.get("sub");
    let Some(claim) = member_claim(payload.get("mbr")) else {
        return Err(CapabilityError::invalid(format!(
            "{MEMBER_GRANT_NOT_MEMBER}: malformed mbr claim"
        )));
    };

    let no_resolver =
        || CapabilityError::invalid(format!("{MEMBER_GRANT_NO_RESOLVER}: {}", display(sub)));
    let subject = sub.and_then(Value::as_str).ok_or_else(no_resolver)?;
    let resolver = find_method_resolver(methods, subject).ok_or_else(no_resolver)?;

    let query = MemberQuery {
        did: display(iss),
        add: claim.add.to_owned(),
        generation: claim.generation,
    };
    let member = match resolver.resolve_member(subject, &query) {
        None => return Err(no_resolver()),
        Some(Ok(member)) => member,
        Some(Err(_)) => {
            return Err(CapabilityError::invalid(format!(
                "{MEMBER_GRANT_NOT_MEMBER}: {}",
                display(iss)
            )));
        }
    };

    if !carries_exactly(iss, &member.key) {
        return Err(CapabilityError::invalid(format!(
            "{MEMBER_GRANT_KEY_MISMATCH}: {}",
            display(iss)
        )));
    }

    let exp = payload.get("exp").and_then(Value::as_f64);
    if !exp.is_some_and(|exp| exp <= member.lease as f64) {
        return Err(CapabilityError::invalid(format!(
            "{MEMBER_GRANT_PAST_LEASE}: {}",
            member.lease
        )));
    }
    let Some(iat) = payload.get("iat").and_then(Value::as_f64) else {
        return Err(CapabilityError::invalid(MEMBER_GRANT_NO_IAT));
    };
    if !exp.is_some_and(|exp| exp - iat <= max_lifetime) {
        return Err(CapabilityError::invalid(format!(
            "{MEMBER_GRANT_TOO_LONG}: {}s",
            number_string(max_lifetime)
        )));
    }

    assert_time_claims(payload, time)?;
    assert_audience_not_revoked(payload, methods)
}
