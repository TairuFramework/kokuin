//! The subject's deny set: `src/audience.ts`.

use kokuin_token::{
    DIDMethodResolver, MethodError, TokenError, find_method_resolver, normalize_did,
};
use serde_json::Value;

use crate::CapabilityError;

/// A capability whose audience the subject revoked. The audience DID is appended.
pub const AUDIENCE_REVOKED: &str = "Invalid capability: audience is revoked by the subject";

/// No registry could answer for the subject's deny set. The subject DID is appended.
pub const DENY_SET_UNAVAILABLE: &str =
    "Invalid capability: no resolver for the subject, so its deny set cannot be checked";

/// `did:key` and `did:peer` carry their own keys and have no deny set to miss.
fn carries_own_keys(did: &str) -> bool {
    did.starts_with("did:key:") || did.starts_with("did:peer:")
}

/// A method failure, thrown as is in TS: `IssuerKeyNotFoundError` keeps its name, anything else
/// is a plain `Error`.
pub(crate) fn method_error(error: MethodError) -> CapabilityError {
    match error {
        MethodError::IssuerKeyNotFound(message) => TokenError::IssuerKeyNotFound(message).into(),
        MethodError::Unresolvable(message) => CapabilityError::Invalid(message),
    }
}

/// Reject a payload whose audience the subject has revoked, read from the subject's current state.
/// Silent for a non-string `sub` or `aud`, and for a method with no deny set; refused when no
/// registry entry answers for a subject that does not carry its own keys.
pub(crate) fn assert_audience_not_revoked(
    payload: &Value,
    methods: &[&dyn DIDMethodResolver],
) -> Result<(), CapabilityError> {
    let (Some(sub), Some(aud)) = (payload["sub"].as_str(), payload["aud"].as_str()) else {
        return Ok(());
    };
    let Some(resolver) = find_method_resolver(methods, sub) else {
        if carries_own_keys(sub) {
            return Ok(());
        }
        return Err(CapabilityError::invalid(format!(
            "{DENY_SET_UNAVAILABLE}: {sub}"
        )));
    };
    let Some(denied) = resolver.resolve_deny_set(sub) else {
        return Ok(());
    };
    let audience = normalize_did(aud);
    // Third-party resolvers may return raw entries, so both sides are canonicalised.
    if denied
        .map_err(method_error)?
        .iter()
        .any(|entry| normalize_did(entry) == audience)
    {
        return Err(CapabilityError::invalid(format!(
            "{AUDIENCE_REVOKED}: {aud}"
        )));
    }
    Ok(())
}
