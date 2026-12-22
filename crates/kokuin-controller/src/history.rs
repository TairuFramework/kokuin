use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

use crate::canonical::{dismantle, within_input_depth};
use crate::epoch::EpochLimits;
use crate::fold::{FoldFailure, Folded, KeyState, fold_chain_only};
use crate::js::{prop, to_number};
use crate::limits::MAX_LOG_EVENTS;
use crate::log::{
    ControllerLog, LOG_FORKED, LOG_NOT_AUTHORITATIVE, LOG_TOO_LARGE, MALFORMED_LOG, applied_copies,
    with_epoch,
};
use crate::supersede::{ResolveFailure, ResolveResult, resolve_branches};
use crate::{ControllerError, fold::fold_chain};

pub type LogUpdate<'a> =
    dyn FnMut(Option<&ControllerLog>) -> Result<ControllerLog, ControllerError> + 'a;

pub trait LogStore {
    fn get(&self, did: &str) -> Option<ControllerLog>;

    fn merge(
        &self,
        did: &str,
        update: &mut LogUpdate<'_>,
    ) -> Result<ControllerLog, ControllerError>;
}

#[derive(Debug, Default)]
pub struct MemoryLogStore {
    logs: Mutex<HashMap<String, ControllerLog>>,
}

impl MemoryLogStore {
    #[must_use]
    pub fn put(&self, did: &str, log: ControllerLog) -> bool {
        if !log.has_only_wire_fields()
            || !log.chain.iter().chain(&log.events).all(within_input_depth)
        {
            log.chain.into_iter().chain(log.events).for_each(dismantle);
            return false;
        }
        self.lock().insert(did.to_owned(), log);
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, ControllerLog>> {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl LogStore for MemoryLogStore {
    fn get(&self, did: &str) -> Option<ControllerLog> {
        self.lock()
            .get(did)
            .filter(|log| log.has_only_wire_fields())
            .cloned()
    }

    fn merge(
        &self,
        did: &str,
        update: &mut LogUpdate<'_>,
    ) -> Result<ControllerLog, ControllerError> {
        let mut logs = self.lock();
        let next = update(logs.get(did).filter(|log| log.has_only_wire_fields()))?;
        if !next.has_only_wire_fields()
            || !next
                .chain
                .iter()
                .chain(&next.events)
                .all(within_input_depth)
        {
            next.chain
                .into_iter()
                .chain(next.events)
                .for_each(dismantle);
            return Err(ControllerError::plain(MALFORMED_LOG));
        }
        if logs.get(did) != Some(&next) {
            logs.insert(did.to_owned(), next.clone());
        }
        Ok(next)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuthoritativeLog {
    pub log: ControllerLog,
    pub result: Folded,
}

fn recall(did: &str, seen: Option<&ControllerLog>) -> Option<(ControllerLog, KeyState)> {
    let seen = seen?;
    if seen.chain.is_empty() || !seen.has_only_wire_fields() {
        return None;
    }
    let states = fold_chain_only(did, &seen.chain).ok()?;
    let head = states.last()?.clone();
    Some((seen.clone(), head))
}

fn retain_chain_history(did: &str, winner: Vec<Value>, other: &[Value]) -> Vec<Value> {
    let Ok(held) = fold_chain_only(did, &winner) else {
        return winner;
    };
    let Ok(source) = fold_chain_only(did, other) else {
        return winner;
    };
    let Some(head) = held.last() else {
        return winner;
    };
    let mut kept: std::collections::HashSet<_> =
        held.iter().map(|state| state.digest.clone()).collect();
    let mut chain = winner;
    for (i, state) in source.iter().enumerate() {
        if kept.contains(&state.digest)
            || i.checked_sub(1)
                .is_some_and(|prior| source[prior].digest == state.digest)
        {
            continue;
        }
        let Some(before) = chain.iter().position(|entry| {
            to_number(prop(entry, "event").and_then(|event| prop(event, "g"))) > state.generation
        }) else {
            continue;
        };
        let mut candidate = chain.clone();
        candidate.insert(before, other[i].clone());
        if fold_chain_only(did, &candidate).is_ok_and(|states| {
            states
                .last()
                .is_some_and(|state| state.digest == head.digest)
        }) {
            chain = candidate;
            kept.insert(state.digest.clone());
        }
    }
    chain
}

pub fn authoritative_log(
    did: &str,
    loaded: &Value,
    seen: Option<&ControllerLog>,
    context: &str,
    limits: EpochLimits,
) -> Result<AuthoritativeLog, ControllerError> {
    let invalid = |failure: FoldFailure| {
        let message = format!(
            "{context}: invalid log for {did}: {} at event {}",
            failure.reason, failure.index
        );
        match failure.reason.as_str() {
            LOG_TOO_LARGE => {
                ControllerError::refused(crate::error_registry::CONTROLLER_LOG_TOO_LARGE, message)
            }
            crate::fold::RESET_SEQUENCE
            | crate::fold::PREVIOUS_DIGEST
            | crate::fold::SEQUENCE_GAP => {
                ControllerError::refused(crate::error_registry::CONTROLLER_LOG_DETACHED, message)
            }
            _ => ControllerError::plain(message),
        }
    };
    let Some(loaded) = ControllerLog::from_value(loaded) else {
        return Err(invalid(FoldFailure::new(MALFORMED_LOG, 0)));
    };
    if loaded.events.len() > MAX_LOG_EVENTS {
        return Err(invalid(FoldFailure::new(LOG_TOO_LARGE, -1)));
    }
    let loaded = loaded.snapshot();
    let seen = seen
        .filter(|log| log.has_only_wire_fields())
        .map(ControllerLog::snapshot);
    let mut states = fold_chain(did, &loaded.chain).map_err(invalid)?;
    let Some(loaded_head) = states.last().map(|state| state.digest.clone()) else {
        return Err(invalid(FoldFailure::new("no state produced", 0)));
    };

    let mut chain = loaded.chain.clone();
    let memory = recall(did, seen.as_ref());
    if let Some((memory_log, memory_head)) = &memory
        && !states
            .iter()
            .any(|state| state.digest == memory_head.digest)
    {
        let winner = match resolve_branches(did, &[memory_log.chain.clone(), loaded.chain.clone()])
        {
            ResolveResult::Winner { winner, .. } => winner,
            ResolveResult::Failed { failure, .. } => {
                let (reason, message) = if failure == ResolveFailure::Duplicity {
                    (crate::error_registry::CONTROLLER_LOG_FORKED, LOG_FORKED)
                } else {
                    (
                        crate::error_registry::CONTROLLER_LOG_NOT_AUTHORITATIVE,
                        LOG_NOT_AUTHORITATIVE,
                    )
                };
                return Err(ControllerError::refused(
                    reason,
                    format!("{message}: {did}"),
                ));
            }
        };
        let winner_states = fold_chain_only(did, &winner).ok();
        let winner_head = winner_states
            .as_ref()
            .and_then(|states| states.last())
            .map(|state| state.digest.clone());
        let Some(winner_states) = winner_states.filter(|_| winner_head == Some(loaded_head)) else {
            return Err(ControllerError::refused(
                crate::error_registry::CONTROLLER_LOG_NOT_AUTHORITATIVE,
                format!("{LOG_NOT_AUTHORITATIVE}: {did}"),
            ));
        };
        chain = winner;
        states = winner_states;
    }

    if let Some((memory_log, _)) = &memory {
        chain = retain_chain_history(did, chain, &memory_log.chain);
        states = fold_chain_only(did, &chain).map_err(invalid)?;
    }

    let trusted = memory.as_ref().map(|(log, _)| log.events.as_slice());
    let held = with_epoch(did, states, &loaded.events, limits, trusted).map_err(invalid)?;
    let events = applied_copies(&held, limits);
    Ok(AuthoritativeLog {
        log: ControllerLog { chain, events },
        result: held.result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_refuses_an_over_deep_log_without_recursion() {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let mut deep = Value::Null;
                for _ in 0..200_000 {
                    deep = Value::Array(vec![deep]);
                }
                let store = MemoryLogStore::default();
                let log = ControllerLog {
                    chain: Vec::new(),
                    events: vec![deep],
                };
                assert!(!store.put("did:kokuin:zX", log));
                assert_eq!(store.get("did:kokuin:zX"), None);
                assert!(store.put("did:kokuin:zX", ControllerLog::default()));
            })
            .expect("spawn")
            .join()
            .expect("no panic");
    }
}
