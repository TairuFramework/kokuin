//! Time claim checks: `src/time.ts`. Claims compare as `f64`, as TS numbers do.

use serde_json::Value;

use crate::CapabilityError;
use crate::js::{defined, to_number};

pub(crate) fn assert_non_expired(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match defined(payload, "exp") {
        Some(exp) if to_number(exp) < at_time => {
            Err(CapabilityError::invalid("Invalid token: expired"))
        }
        _ => Ok(()),
    }
}

pub(crate) fn assert_valid_issued_at(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match defined(payload, "iat") {
        Some(iat) if to_number(iat) > at_time => Err(CapabilityError::invalid(
            "Invalid token: issued in the future",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn assert_valid_not_before(
    payload: &Value,
    at_time: f64,
) -> Result<(), CapabilityError> {
    match defined(payload, "nbf") {
        Some(nbf) if to_number(nbf) > at_time => {
            Err(CapabilityError::invalid("Invalid token: not yet valid"))
        }
        _ => Ok(()),
    }
}

/// `exp`, then `nbf`, then `iat`: the three claims a payload no `verifyToken` saw is held to.
pub(crate) fn assert_time_claims(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    assert_non_expired(payload, at_time)?;
    assert_valid_not_before(payload, at_time)?;
    assert_valid_issued_at(payload, at_time)
}
