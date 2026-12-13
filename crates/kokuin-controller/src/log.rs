use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::canonical::{digest_of, is_canonicalizable, within_input_depth};
use crate::epoch::{EpochLimits, fold_epoch_detailed};
use crate::events::is_negative_zero;
use crate::fold::{FoldFailure, Folded, KeyState};
use crate::js::prop;

pub const LOG_TOO_LARGE: &str = "controller log exceeds request limits";
pub const MALFORMED_LOG: &str = "malformed log";
pub const LOG_NOT_AUTHORITATIVE: &str = "the loaded log does not supersede the one already seen";
pub const LOG_FORKED: &str = "the loaded log and the one already seen are a fork";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ControllerLog {
    pub chain: Vec<Value>,
    pub events: Vec<Value>,
}

impl ControllerLog {
    pub fn from_value(value: &Value) -> Option<Self> {
        if !within_input_depth(value) || !has_only_log_fields(value) {
            return None;
        }
        Some(Self {
            chain: prop(value, "chain")?.as_array()?.clone(),
            events: prop(value, "events")?.as_array()?.clone(),
        })
    }

    pub(crate) fn has_only_wire_fields(&self) -> bool {
        self.chain
            .iter()
            .chain(&self.events)
            .all(has_only_wire_fields)
    }

    pub fn to_value(&self) -> Value {
        json!({ "chain": self.chain, "events": self.events })
    }

    pub(crate) fn snapshot(&self) -> Self {
        Self {
            chain: snapshot_entries(&self.chain),
            events: snapshot_entries(&self.events),
        }
    }
}

pub(crate) fn has_only_log_fields(value: &Value) -> bool {
    only_fields(value, &["chain", "events"])
        && ["chain", "events"].iter().all(|key| {
            prop(value, key)
                .and_then(Value::as_array)
                .is_some_and(|entries| entries.iter().all(has_only_wire_fields))
        })
}

fn only_fields(value: &Value, fields: &[&str]) -> bool {
    value
        .as_object()
        .is_none_or(|object| object.iter().all(|(key, _)| fields.contains(&key.as_str())))
}

fn has_negative_zero(value: &Value) -> bool {
    let mut pending = vec![value];
    while let Some(entry) = pending.pop() {
        if is_negative_zero(Some(entry)) {
            return true;
        }
        match entry {
            Value::Array(items) => pending.extend(items),
            Value::Object(object) => pending.extend(object.values()),
            _ => {}
        }
    }
    false
}

pub(crate) fn has_only_wire_fields(value: &Value) -> bool {
    if has_negative_zero(value) || !only_fields(value, &["event", "sigs", "recoveryKey"]) {
        return false;
    }
    let Some(event) = prop(value, "event") else {
        return true;
    };
    let fields: &[&str] = match prop(event, "t").and_then(Value::as_str) {
        Some("icp") => &[
            "v", "t", "i", "g", "s", "p", "crit", "k", "ka", "n", "kt", "nt", "r",
        ],
        Some("rot") => &[
            "v", "t", "i", "g", "s", "p", "crit", "k", "ka", "n", "kt", "nt", "a", "m", "u", "d",
        ],
        Some("add") => &[
            "v", "t", "i", "g", "e", "p", "crit", "by", "did", "key", "lease",
        ],
        Some("ren") => &["v", "t", "i", "g", "e", "p", "crit", "by", "add", "lease"],
        Some("rmv") => &["v", "t", "i", "g", "e", "p", "crit", "by", "add"],
        Some("rev") => &["v", "t", "i", "g", "e", "p", "crit", "by", "x"],
        _ => &["v", "t", "i", "g", "s", "e", "p", "crit", "by"],
    };
    only_fields(event, fields)
        && ["m", "u"].iter().all(|key| {
            prop(event, key)
                .and_then(Value::as_array)
                .is_none_or(|members| {
                    members
                        .iter()
                        .all(|member| only_fields(member, &["did", "key", "add", "lease"]))
                })
        })
}

pub(crate) fn snapshot_entries(entries: &[Value]) -> Vec<Value> {
    entries
        .iter()
        .map(|entry| {
            if !matches!(entry, Value::Object(_) | Value::Array(_)) {
                return entry.clone();
            }
            let mut out = Map::new();
            if let Some(event) = prop(entry, "event").filter(|event| is_canonicalizable(event)) {
                out.insert("event".into(), event.clone());
            }
            if let Some(sigs) = prop(entry, "sigs") {
                out.insert("sigs".into(), sigs.clone());
            }
            if let Some(recovery_key) = prop(entry, "recoveryKey") {
                out.insert("recoveryKey".into(), recovery_key.clone());
            }
            Value::Object(out)
        })
        .collect()
}

pub(crate) fn unchanged_entries(owned: &[Value], original: &[Value]) -> bool {
    owned.len() == original.len()
        && owned.iter().zip(original).all(|(entry, candidate)| {
            if !matches!(entry, Value::Object(_) | Value::Array(_))
                || !matches!(candidate, Value::Object(_) | Value::Array(_))
            {
                return false;
            }
            let same_sigs = match (prop(entry, "sigs"), prop(candidate, "sigs")) {
                (Some(Value::Array(a)), Some(Value::Array(b))) => {
                    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.is_string() && a == b)
                }
                _ => false,
            };
            let candidate_event = prop(candidate, "event");
            prop(entry, "recoveryKey") == prop(candidate, "recoveryKey")
                && same_sigs
                && candidate_event.is_some_and(is_canonicalizable)
                && prop(entry, "event").map(digest_of) == candidate_event.map(digest_of)
        })
}

pub(crate) struct HeldFold {
    pub result: Folded,
    pub authentic: HashMap<String, Value>,
}

pub(crate) fn with_epoch(
    did: &str,
    states: Vec<KeyState>,
    events: &[Value],
    limits: EpochLimits,
    trusted: Option<&[Value]>,
) -> Result<HeldFold, FoldFailure> {
    let detail = fold_epoch_detailed(did, &states, events, trusted, limits)
        .map_err(|reason| FoldFailure::new(reason, -1))?;
    Ok(HeldFold {
        result: Folded {
            states,
            head: detail.head,
            applied: detail.applied,
            pending: detail.pending,
            rejected: detail.rejected,
        },
        authentic: detail.authentic,
    })
}

pub(crate) fn applied_copies(held: &HeldFold, limits: EpochLimits) -> Vec<Value> {
    let keep = if held.result.head.saturated {
        held.result
            .applied
            .iter()
            .take(limits.max_epoch_events.saturating_add(1))
            .collect::<Vec<_>>()
    } else {
        held.result.applied.iter().collect()
    };
    keep.into_iter()
        .filter_map(|digest| held.authentic.get(digest))
        .map(|copy| {
            json!({
                "event": prop(copy, "event").cloned().unwrap_or(Value::Null),
                "sigs": prop(copy, "sigs").cloned().unwrap_or(Value::Null),
            })
        })
        .collect()
}
