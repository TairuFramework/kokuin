use kokuin_token::document::{Relationship, signing_keys_of};
use kokuin_token::{MemberQuery, ResolvedSigningKey, find_method_resolver};
use serde_json::Value;

use crate::audience::assert_audience_not_revoked;
use crate::js::{display, number_string};
use crate::time::assert_time_claims;
use crate::{CapabilityError, ChainOptions};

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

fn carries_exactly(iss: Option<&Value>, pinned: &ResolvedSigningKey) -> bool {
    let Some(keys) = iss
        .and_then(Value::as_str)
        .and_then(|did| signing_keys_of(did, Relationship::AssertionMethod))
    else {
        return false;
    };
    match keys.as_slice() {
        [key] if key.alg == kokuin_token::AUTHORITY_KEY_ALGORITHM => {
            pinned.alg == key.alg && key.public_key == pinned.public_key
        }
        _ => false,
    }
}

pub(crate) fn assert_member_root(
    payload: &Value,
    time: f64,
    max_lifetime: f64,
    options: &ChainOptions<'_>,
) -> Result<(), CapabilityError> {
    let iss = payload.get("iss");
    let sub = payload.get("sub");
    let Some(claim) = member_claim(payload.get("mbr")) else {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{MEMBER_GRANT_NOT_MEMBER}: malformed mbr claim"),
        ));
    };

    let no_resolver = || {
        CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{MEMBER_GRANT_NO_RESOLVER}: {}", display(sub)),
        )
    };
    let subject = sub.and_then(Value::as_str).ok_or_else(no_resolver)?;
    let resolver = find_method_resolver(options.methods, subject).ok_or_else(no_resolver)?;

    let query = MemberQuery {
        did: display(iss),
        add: claim.add.to_owned(),
        generation: claim.generation,
    };
    let member = match resolver.resolve_member(subject, &query) {
        None => return Err(no_resolver()),
        Some(Ok(member)) => member,
        Some(Err(_)) => {
            return Err(CapabilityError::refused(
                crate::error_registry::INVALID_CAPABILITY,
                format!("{MEMBER_GRANT_NOT_MEMBER}: {}", display(iss)),
            ));
        }
    };

    if !carries_exactly(iss, &member.authority_key) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{MEMBER_GRANT_KEY_MISMATCH}: {}", display(iss)),
        ));
    }

    let exp = payload.get("exp").and_then(Value::as_f64);
    if !exp.is_some_and(|exp| exp <= member.lease as f64) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{MEMBER_GRANT_PAST_LEASE}: {}", member.lease),
        ));
    }
    let Some(iat) = payload.get("iat").and_then(Value::as_f64) else {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            MEMBER_GRANT_NO_IAT,
        ));
    };
    if !exp.is_some_and(|exp| exp - iat <= max_lifetime) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{MEMBER_GRANT_TOO_LONG}: {}s", number_string(max_lifetime)),
        ));
    }

    assert_time_claims(payload, time)?;
    assert_audience_not_revoked(payload, options)
}
