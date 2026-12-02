//! The JavaScript semantics the checks lean on, for payload claims TS never type-checks.

use kokuin_token::normalize_did;
use serde_json::Value;

/// A claim that is neither absent nor `null` (`claim != null`).
pub(crate) fn defined<'a>(payload: &'a Value, key: &str) -> Option<&'a Value> {
    payload.get(key).filter(|value| !value.is_null())
}

/// `normalizeDID(a) === normalizeDID(b)`, `None` being `undefined`. Strings compare canonically,
/// other primitives by value; objects and arrays are never identical.
pub(crate) fn same_did(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(Value::String(a)), Some(Value::String(b))) => normalize_did(a) == normalize_did(b),
        (Some(Value::Number(a)), Some(Value::Number(b))) => a.as_f64() == b.as_f64(),
        (Some(Value::Bool(a)), Some(Value::Bool(b))) => a == b,
        (Some(Value::Null), Some(Value::Null)) => true,
        _ => false,
    }
}

/// A claim as the number a relational comparison reads: numbers as themselves, booleans as 0 or 1,
/// anything else `NaN`, which no comparison holds for.
pub(crate) fn to_number(value: &Value) -> f64 {
    match value {
        Value::Number(number) => number.as_f64().unwrap_or(f64::NAN),
        Value::Bool(flag) => f64::from(u8::from(*flag)),
        _ => f64::NAN,
    }
}

/// `String(value)` for a number.
pub(crate) fn number_string(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e21 {
        format!("{}", value as i128)
    } else {
        value.to_string()
    }
}

/// `String(value)` for a claim interpolated into a message, `None` being `undefined`.
pub(crate) fn display(value: Option<&Value>) -> String {
    match value {
        None => "undefined".into(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number_string(number.as_f64().unwrap_or(f64::NAN)),
        Some(Value::Object(_)) => "[object Object]".into(),
        Some(other) => other.to_string(),
    }
}
