use serde_json::Value;

use crate::CapabilityError;
use crate::js::defined;

pub(crate) fn time_claim(payload: &Value, claim: &str) -> Result<Option<f64>, CapabilityError> {
    match defined(payload, claim) {
        None => Ok(None),
        Some(value) => value.as_f64().map(Some).ok_or_else(|| {
            CapabilityError::refused(
                kokuin_token::error_registry::INVALID_TOKEN,
                format!("Invalid token: {claim} must be a finite number"),
            )
        }),
    }
}

pub(crate) fn assert_non_expired(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match time_claim(payload, "exp")? {
        Some(exp) if exp < at_time => Err(CapabilityError::refused(
            crate::error_registry::CAPABILITY_EXPIRED,
            "Invalid token: expired",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn assert_valid_issued_at(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    match time_claim(payload, "iat")? {
        Some(iat) if iat > at_time => Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_TOKEN,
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
        Some(nbf) if nbf > at_time => Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_TOKEN,
            "Invalid token: not yet valid",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn assert_time_claims(payload: &Value, at_time: f64) -> Result<(), CapabilityError> {
    assert_non_expired(payload, at_time)?;
    assert_valid_not_before(payload, at_time)?;
    assert_valid_issued_at(payload, at_time)
}
