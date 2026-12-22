use kokuin_token::document::{Relationship, signing_keys_of};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kokuin_token::{KeyAlgorithm, OrderedSet, document_denied, peer4};
use serde_json::Value;

use crate::canonical::digest_of_str;
use crate::events::{MemberEntry, is_key_target, key_list, key_target, member_entry};
use crate::keys::try_decode_key_in;
use crate::policy::MEMBER_PIN_ALGORITHMS;

pub const ROTATE_NEEDS_SNAPSHOT: &str = "rotate carries no state snapshot";
pub const SNAPSHOT_MALFORMED: &str = "malformed state snapshot";
pub const SNAPSHOT_MEMBER_KEY_IS_ROOT: &str = "snapshot member key is a root key";
pub const SNAPSHOT_MEMBER_DID_MISMATCH: &str = "snapshot member DID does not carry its key";
pub const SNAPSHOT_MEMBER_DOCUMENT_MISSING: &str = "snapshot member document is missing";
pub const SNAPSHOT_MEMBER_DOCUMENT_REPEATED: &str = "snapshot repeats a member document";
pub const SNAPSHOT_DROPS_RETIRED_KEY: &str = "snapshot drops a retired key denial";

pub(crate) fn member_carries_key(did: &str, key: &str) -> bool {
    if !peer4::is_peer4_did(did) {
        return false;
    }
    match signing_keys_of(did, Relationship::Authentication) {
        Some(keys) => match keys.as_slice() {
            [carried] if MEMBER_PIN_ALGORITHMS.contains(&carried.alg) => {
                matches!(try_decode_key_in(key, MEMBER_PIN_ALGORITHMS, &[]),
                    Some((KeyAlgorithm::Signature(pinned), pin)) if pinned == carried.alg && pin == carried.public_key)
            }
            _ => false,
        },
        _ => false,
    }
}

pub(crate) struct RootKeySet {
    pub keys: HashSet<String>,
    pub commitments: HashSet<String>,
    pub recovery: String,
}

pub(crate) fn is_root_key(key: &str, root: &RootKeySet) -> bool {
    if root.keys.contains(key) {
        return true;
    }
    let digest = digest_of_str(key);
    root.commitments.contains(&digest) || digest == root.recovery
}

pub(crate) struct WireSnapshot<'a> {
    pub members: Option<&'a Value>,
    pub removed: Option<&'a Value>,
    pub deny: Option<&'a Value>,
}

pub type MemberDocuments = Arc<HashMap<Arc<str>, Arc<str>>>;

pub(crate) struct Snapshot {
    pub documents: MemberDocuments,
    pub members: Vec<MemberEntry>,
    pub removed: Vec<MemberEntry>,
    pub deny: Vec<String>,
}

pub(crate) fn validate_snapshot(
    snapshot: &WireSnapshot<'_>,
    root: &RootKeySet,
    tombstones: &HashSet<String>,
    mut documents: MemberDocuments,
) -> Result<Snapshot, &'static str> {
    let empty = Vec::new();
    let (Some(members), Some(removed), Some(deny)) = (
        snapshot.members.and_then(Value::as_array),
        match snapshot.removed {
            None => Some(&empty),
            Some(value) => value.as_array(),
        },
        key_list(snapshot.deny),
    ) else {
        return Err(SNAPSHOT_MALFORMED);
    };
    if deny
        .iter()
        .any(|target| target.starts_with('#') && !is_key_target(target))
    {
        return Err(SNAPSHOT_MALFORMED);
    }
    let allowed_pin = |entry: &MemberEntry| {
        matches!(
            try_decode_key_in(&entry.key, MEMBER_PIN_ALGORITHMS, &[]),
            Some((KeyAlgorithm::Signature(_), _))
        )
    };
    let mut adds = HashSet::new();
    let mut pins = HashSet::new();
    let mut live = Vec::with_capacity(members.len());
    for value in members {
        let entry = member_entry(value)
            .filter(allowed_pin)
            .ok_or(SNAPSHOT_MALFORMED)?;
        if adds.contains(&entry.add) || pins.contains(&entry.key) {
            return Err(SNAPSHOT_MALFORMED);
        }
        adds.insert(entry.add.clone());
        pins.insert(entry.key.clone());
        live.push(entry);
    }
    let mut gone = Vec::with_capacity(removed.len());
    for value in removed {
        let entry = member_entry(value)
            .filter(allowed_pin)
            .filter(|entry| !adds.contains(&entry.add))
            .ok_or(SNAPSHOT_MALFORMED)?;
        adds.insert(entry.add.clone());
        gone.push(entry);
    }
    if live
        .iter()
        .chain(&gone)
        .any(|entry| is_root_key(&entry.key, root))
    {
        return Err(SNAPSHOT_MEMBER_KEY_IS_ROOT);
    }
    for entry in live.iter_mut().chain(&mut gone) {
        if !peer4::is_peer4_did(&entry.did) {
            return Err(SNAPSHOT_MEMBER_DID_MISMATCH);
        }
        if peer4::is_short_peer4_did(&entry.did) {
            entry.did = documents
                .get(entry.did.as_str())
                .ok_or(SNAPSHOT_MEMBER_DOCUMENT_MISSING)?
                .to_string();
        } else {
            let decoded =
                peer4::decode(&entry.did, None).map_err(|_| SNAPSHOT_MEMBER_DID_MISMATCH)?;
            if documents.contains_key(decoded.short_form.as_str()) {
                return Err(SNAPSHOT_MEMBER_DOCUMENT_REPEATED);
            }
            Arc::make_mut(&mut documents)
                .insert(decoded.short_form.into(), decoded.long_form.into());
        }
    }
    if live
        .iter()
        .chain(&gone)
        .any(|entry| !member_carries_key(&entry.did, &entry.key))
    {
        return Err(SNAPSHOT_MEMBER_DID_MISMATCH);
    }
    let denied: HashSet<&String> = deny.iter().collect();
    if tombstones
        .iter()
        .any(|tombstone| !denied.contains(tombstone))
    {
        return Err(SNAPSHOT_DROPS_RETIRED_KEY);
    }
    Ok(Snapshot {
        documents,
        members: live,
        removed: gone,
        deny,
    })
}

#[derive(Default)]
pub(crate) struct KeyTargets(HashMap<String, String>);

impl KeyTargets {
    pub(crate) fn target(&mut self, key: &str) -> String {
        self.0
            .entry(key.to_owned())
            .or_insert_with(|| key_target(key))
            .clone()
    }
}

impl KeyTargets {
    pub(crate) fn denies(&mut self, entry: &str, member: &MemberEntry) -> bool {
        document_denied(&[entry].into_iter().collect::<OrderedSet>(), &member.did)
    }

    pub(crate) fn names_root(&mut self, target: &str, state: &crate::fold::KeyState) -> bool {
        state
            .keys
            .iter()
            .chain(&state.agreement)
            .any(|key| self.target(key) == target)
            || state
                .next
                .iter()
                .any(|digest| format!("#{digest}") == target)
            || format!("#{}", state.recovery) == target
    }
}
