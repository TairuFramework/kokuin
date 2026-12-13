use std::collections::HashSet;

use serde_json::Value;

use crate::canonical::digest_of;
use crate::fold::{KeyState, fold_chain};
use crate::js::prop;
use crate::log::{has_only_wire_fields, snapshot_entries, unchanged_entries};

#[derive(Clone, Debug, PartialEq)]
pub struct Duplicity {
    pub generation: f64,
    pub seq: f64,
    pub digests: [String; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveFailure {
    Duplicity,
    NoValidBranch,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ResolveResult {
    Winner {
        winner: Vec<Value>,
        superseded: usize,
    },
    Failed {
        failure: ResolveFailure,
        duplicity: Duplicity,
    },
}

fn no_position() -> Duplicity {
    Duplicity {
        generation: -1.0,
        seq: -1.0,
        digests: [String::new(), String::new()],
    }
}

#[derive(Clone)]
struct FoldedBranch {
    source: usize,
    branch: Vec<Value>,
    states: Vec<KeyState>,
    spine: Vec<usize>,
}

impl FoldedBranch {
    fn head(&self) -> &KeyState {
        &self.states[self.states.len() - 1]
    }

    fn spine_digest(&self, j: usize) -> &str {
        &self.states[self.spine[j]].digest
    }
}

fn branch_from(source: usize, branch: Vec<Value>, states: Vec<KeyState>) -> FoldedBranch {
    let mut spine = vec![0];
    for i in 1..states.len() {
        if states[i].digest != states[i - 1].digest {
            spine.push(i);
        }
    }
    FoldedBranch {
        source,
        branch,
        states,
        spine,
    }
}

fn last_digest(folded: &FoldedBranch) -> String {
    folded
        .branch
        .last()
        .and_then(|entry| prop(entry, "event"))
        .map(digest_of)
        .unwrap_or_default()
}

fn preferred(candidate: &FoldedBranch, incumbent: &FoldedBranch) -> bool {
    if candidate.branch.len() != incumbent.branch.len() {
        return candidate.branch.len() < incumbent.branch.len();
    }
    last_digest(candidate) < last_digest(incumbent)
}

fn common_spine(a: &FoldedBranch, b: &FoldedBranch) -> usize {
    let shortest = a.spine.len().min(b.spine.len());
    let mut j = 0;
    while j < shortest && a.spine_digest(j) == b.spine_digest(j) {
        j += 1;
    }
    j
}

fn resolve_contenders(mut group: Vec<FoldedBranch>) -> Result<FoldedBranch, Duplicity> {
    while group.len() > 1 {
        let pivot = &group[0];
        let divergence = group[1..]
            .iter()
            .map(|folded| common_spine(pivot, folded))
            .fold(pivot.spine.len(), usize::min);
        let extended: Vec<FoldedBranch> = group
            .iter()
            .filter(|folded| folded.spine.len() > divergence)
            .cloned()
            .collect();
        if extended.is_empty() {
            break;
        }
        if extended.len() < group.len() {
            group = extended;
            continue;
        }
        let mut digests: Vec<&str> = group
            .iter()
            .map(|folded| folded.spine_digest(divergence))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        digests.sort_unstable();
        let (Some(first), Some(second)) = (digests.first(), digests.get(1)) else {
            break;
        };
        let (first, second) = ((*first).to_owned(), (*second).to_owned());
        let reporter = group
            .iter()
            .find(|folded| folded.spine_digest(divergence) == first)
            .unwrap_or(&group[0]);
        let at = &reporter.states[reporter.spine[divergence]];
        return Err(Duplicity {
            generation: at.generation,
            seq: at.seq,
            digests: [first, second],
        });
    }
    group.into_iter().next().ok_or_else(no_position)
}

pub fn resolve_branches(did: &str, chains: &[Vec<Value>]) -> ResolveResult {
    let snapshots: Vec<Vec<Value>> = chains
        .iter()
        .map(|chain| {
            if chain.iter().all(has_only_wire_fields) {
                snapshot_entries(chain)
            } else {
                Vec::new()
            }
        })
        .collect();
    let valid: Vec<FoldedBranch> = snapshots
        .iter()
        .enumerate()
        .filter_map(|(source, branch)| {
            fold_chain(did, branch)
                .ok()
                .map(|states| branch_from(source, branch.clone(), states))
        })
        .collect();
    match select_winner(valid) {
        Ok((source, superseded)) => {
            let snapshot = &snapshots[source];
            let winner = if unchanged_entries(snapshot, &chains[source]) {
                chains[source].clone()
            } else {
                snapshot.clone()
            };
            ResolveResult::Winner { winner, superseded }
        }
        Err(failed) => failed,
    }
}

fn failed(failure: ResolveFailure, duplicity: Duplicity) -> ResolveResult {
    ResolveResult::Failed { failure, duplicity }
}

fn select_winner(valid: Vec<FoldedBranch>) -> Result<(usize, usize), ResolveResult> {
    if valid.is_empty() {
        return Err(failed(ResolveFailure::NoValidBranch, no_position()));
    }
    let mut by_head: Vec<FoldedBranch> = Vec::new();
    for folded in valid {
        let digest = folded.head().digest.clone();
        match by_head.iter_mut().find(|kept| kept.head().digest == digest) {
            Some(kept) => {
                if preferred(&folded, kept) {
                    *kept = folded;
                }
            }
            None => by_head.push(folded),
        }
    }
    let distinct = by_head;
    let top = distinct
        .iter()
        .map(|folded| folded.head().generation)
        .fold(f64::NEG_INFINITY, f64::max);
    let contenders: Vec<FoldedBranch> = distinct
        .iter()
        .filter(|folded| folded.head().generation == top)
        .map(|folded| {
            let start = folded
                .spine
                .iter()
                .position(|&index| folded.states[index].generation == top)
                .unwrap_or(0);
            FoldedBranch {
                spine: folded.spine[start..].to_vec(),
                ..folded.clone()
            }
        })
        .collect();
    let trimmed = match resolve_contenders(contenders) {
        Ok(winner) => winner,
        Err(duplicity) => {
            let failure = if duplicity.generation < 0.0 {
                ResolveFailure::NoValidBranch
            } else {
                ResolveFailure::Duplicity
            };
            return Err(failed(failure, duplicity));
        }
    };
    let Some(winner) = distinct
        .iter()
        .find(|folded| folded.source == trimmed.source)
    else {
        return Err(failed(ResolveFailure::NoValidBranch, no_position()));
    };
    let kept: HashSet<&str> = (0..winner.spine.len())
        .map(|j| winner.spine_digest(j))
        .collect();
    let superseded = distinct
        .iter()
        .filter(|loser| loser.source != winner.source)
        .map(|loser| {
            (0..loser.spine.len())
                .filter(|&j| !kept.contains(loser.spine_digest(j)))
                .count()
        })
        .sum();
    Ok((winner.source, superseded))
}
