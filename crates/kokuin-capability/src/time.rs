//! Time claim checks: `src/time.ts`. Claims compare as `f64`, as TS numbers do.

use serde_json::Value;

use crate::CapabilityError;
use crate::js::defined;

/// A time claim: `None` when absent or `null`, refused when present and not a number (JSON has no
/// non-finite numbers).
pub(crate) fn time_claim(payload: &Value, claim: &str) -> Result<Option<f64>, CapabilityError> {
    match defined(payload, claim) {
        None => Ok(None),
        Some(value) => value.as_f64().map(Some).ok_or_else(|| {
            CapabilityError::invalid(format!("Invalid token: {claim} must be a finite number"))
        }),
    }
}

pub(crate) fn assert_non_expired(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match time_claim(payload, "exp")? {
        Some(exp) if exp < at_time => Err(CapabilityError::invalid("Invalid token: expired")),
        _ => Ok(()),
    }
}

pub(crate) fn assert_valid_issued_at(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match time_claim(payload, "iat")? {
        Some(iat) if iat > at_time => Err(CapabilityError::invalid(
            "Invalid token: issued in the future",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn assert_valid_not_before(
    payload: &Value,
    at_time: f64,
) -> Result<(), CapabilityError> {
    match time_claim(payload, "nbf")? {
        Some(nbf) if nbf > at_time => Err(CapabilityError::invalid("Invalid token: not yet valid")),
        _ => Ok(()),
    }
}

/// `exp`, then `nbf`, then `iat`: the three claims a payload no `verifyToken` saw is held to.
pub(crate) fn assert_time_claims(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    assert_non_expired(payload, at_time)?;
    assert_valid_not_before(payload, at_time)?;
    assert_valid_issued_at(payload, at_time)
}
