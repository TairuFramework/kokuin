use kokuin_token::{
    DIDMethodResolver, MethodError, TokenError, find_method_resolver, normalize_did,
};
use serde_json::Value;

use crate::CapabilityError;

pub const AUDIENCE_REVOKED: &str = "Invalid capability: audience is revoked by the subject";

pub const DENY_SET_UNAVAILABLE: &str =
    "Invalid capability: no resolver for the subject, so its deny set cannot be checked";

fn carries_own_keys(did: &str) -> bool {
    did.starts_with("did:key:") || did.starts_with("did:peer:")
}

pub(crate) fn method_error(error: MethodError) -> CapabilityError {
    match error {
        MethodError::IssuerKeyNotFound(message) => TokenError::IssuerKeyNotFound(message).into(),
        MethodError::Unresolvable(message) => CapabilityError::Invalid(message),
    }
}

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
