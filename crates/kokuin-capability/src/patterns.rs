//! Permission patterns: `src/patterns.ts`.

use serde_json::Value;

use crate::CapabilityError;

/// A permission: actions and resources. A TS string is a one-entry list, which every check below
/// treats exactly as TS treats the bare string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub act: Vec<String>,
    pub res: Vec<String>,
}

impl Permission {
    /// Reads `{ act, res }`, each a string or an array of strings.
    pub fn from_value(value: &Value) -> Result<Self, CapabilityError> {
        Ok(Self {
            act: string_or_strings(&value["act"]).ok_or_else(|| invalid_permission("act"))?,
            res: string_or_strings(&value["res"]).ok_or_else(|| invalid_permission("res"))?,
        })
    }
}

/// `isStringOrStringArray`, keeping the strings.
fn string_or_strings(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(single) => Some(vec![single.clone()]),
        Value::Array(entries) => entries
            .iter()
            .map(|entry| entry.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn invalid_permission(field: &str) -> CapabilityError {
    CapabilityError::invalid(format!(
        "Invalid permission: {field} must be a string or an array of strings"
    ))
}

/// Component characters: ASCII alphanumerics and `-_.:#`.
fn is_component_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '#')
}

fn invalid_pattern(reason: &str) -> CapabilityError {
    CapabilityError::invalid(format!("Invalid pattern: {reason}"))
}

/// Validates one pattern: `*`, or `/`-separated components with `*` only as a whole last
/// component. The checks run in the TS order, so the first failure reports the same message.
pub fn assert_valid_pattern(pattern: &str) -> Result<(), CapabilityError> {
    if pattern == "*" {
        return Ok(());
    }
    if pattern.is_empty() {
        return Err(invalid_pattern("empty string"));
    }
    if pattern.chars().any(|c| c <= '\u{1f}') {
        return Err(invalid_pattern("contains control characters"));
    }
    if pattern.starts_with('/') || pattern.ends_with('/') {
        return Err(invalid_pattern("leading or trailing slash"));
    }
    if pattern.contains("//") {
        return Err(invalid_pattern("double slash"));
    }
    if pattern.contains("../") || pattern.contains("./") {
        return Err(invalid_pattern("path traversal"));
    }
    let parts: Vec<&str> = pattern.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if *part == "*" {
            if i != parts.len() - 1 {
                return Err(invalid_pattern("wildcard must be the last component"));
            }
        } else if part.contains('*') {
            return Err(invalid_pattern("wildcard must be a standalone component"));
        } else if part.is_empty() || !part.chars().all(is_component_char) {
            return Err(invalid_pattern("invalid characters"));
        }
    }
    Ok(())
}

/// Whether `value` (the requested side) equals `pattern` (the granted side), or `pattern` is `*`.
pub fn is_match(pattern: &str, value: &str) -> bool {
    value == pattern || pattern == "*"
}

/// `hasPartsMatch`: the grant's segments match the request's at the same depth, a `*` grant
/// segment matching the remainder. A grant deeper than the request does not authorize it, and
/// there is no implicit descent.
fn has_parts_match(pattern: &str, value: &str) -> bool {
    let requested: Vec<&str> = value.split('/').collect();
    let granted: Vec<&str> = pattern.split('/').collect();
    for (i, grant) in granted.iter().enumerate() {
        if *grant == "*" {
            return true;
        }
        if i >= requested.len() || *grant != requested[i] {
            return false;
        }
    }
    requested.len() == granted.len()
}

fn grants(act: &str, res: &str, requested_act: &str, requested_res: &str) -> bool {
    if act.is_empty() || res.is_empty() {
        return false;
    }
    if is_match(act, requested_act) && is_match(res, requested_res) {
        return true;
    }
    has_parts_match(act, requested_act) && has_parts_match(res, requested_res)
}

/// Whether `granted` authorizes every requested action on every requested resource: each pair
/// must be covered by some granted action on some granted resource.
pub fn has_permission(granted: &Permission, requested: &Permission) -> bool {
    requested.act.iter().all(|requested_act| {
        requested.res.iter().all(|requested_res| {
            granted.act.iter().any(|act| {
                granted
                    .res
                    .iter()
                    .any(|res| grants(act, res, requested_act, requested_res))
            })
        })
    })
}
