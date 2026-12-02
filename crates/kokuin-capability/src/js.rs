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

/// `String(value)` for a number: the shortest round-trip digits, in exponent form below 1e-6 and
/// from 1e21 up.
pub(crate) fn number_string(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if value == 0.0 {
        // `String(-0)` is "0".
        return "0".into();
    }
    let magnitude = value.abs();
    if (1e-6..1e21).contains(&magnitude) {
        return format!("{value}");
    }
    let exponent = format!("{value:e}");
    match exponent.split_once('e') {
        Some((digits, power)) if !power.starts_with('-') => format!("{digits}e+{power}"),
        _ => exponent,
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

#[cfg(test)]
mod tests {
    use super::number_string;

    #[test]
    fn number_string_matches_js() {
        for (value, expected) in [
            (0.0, "0"),
            (-0.0, "0"),
            (5.0, "5"),
            (-12.5, "-12.5"),
            (0.1 + 0.2, "0.30000000000000004"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (-1.5e-7, "-1.5e-7"),
            (999_999_999_999_999_900_000.0, "999999999999999900000"),
            (1e21, "1e+21"),
            (-1e21, "-1e+21"),
            (1.2345e30, "1.2345e+30"),
            (f64::MAX, "1.7976931348623157e+308"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
        ] {
            assert_eq!(number_string(value), expected, "{value:e}");
        }
    }
}
