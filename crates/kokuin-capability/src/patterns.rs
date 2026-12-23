use serde_json::Value;

use crate::CapabilityError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub act: Vec<String>,
    pub res: Vec<String>,
}

impl Permission {
    pub fn from_value(value: &Value) -> Result<Self, CapabilityError> {
        Ok(Self {
            act: string_or_strings(&value["act"]).ok_or_else(|| invalid_permission("act"))?,
            res: string_or_strings(&value["res"]).ok_or_else(|| invalid_permission("res"))?,
        })
    }
}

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

fn is_component_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '#')
}

fn invalid_pattern(reason: &str) -> CapabilityError {
    CapabilityError::refused(
        crate::error_registry::INVALID_PATTERN,
        format!("Invalid pattern: {reason}"),
    )
}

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

pub fn is_match(pattern: &str, value: &str) -> bool {
    value == pattern || pattern == "*"
}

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
