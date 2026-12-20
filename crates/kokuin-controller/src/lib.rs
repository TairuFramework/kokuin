#![forbid(unsafe_code)]

mod canonical;
mod epoch;
mod error;
mod events;
mod fold;
#[cfg(feature = "golden-vectors")]
pub mod golden;
mod history;
mod js;
mod keys;
mod limits;
mod log;
mod members;
mod ordered;
mod policy;
mod resolver;
mod state_resolver;
mod subject_revoke;
mod supersede;

pub use canonical::{MAX_CANONICAL_DEPTH, MAX_INPUT_DEPTH, is_canonicalizable, try_digest_of};
pub use epoch::{
    ADD_DID_MISMATCH, ADD_KEY_ALREADY_MEMBER, ADD_KEY_DENIED, ADD_KEY_IS_ROOT, ADD_NOT_ROOT,
    EpochDetail, EpochLimits, MEMBER_REVOKES_MEMBER, REVOKE_NAMES_ROOT_KEY, SELF_REMOVE,
    SELF_RENEW, TOO_MANY_FAILED_SIGNATURES, UNKNOWN_MEMBER, fold_epoch_detailed,
    is_epoch_event_shape,
};
pub use error::ControllerError;
pub use events::{
    DID_PREFIX, KEY_TARGET_PREFIX, MemberEntry, did_from_inception, is_key_target, key_target,
    verify_signatures,
};
pub use fold::{
    AgreementRecord, FoldFailure, FoldOutcome, Folded, KeyState, MAX_SKIPPED_SLACK, MemberState,
    RESET_HAS_TOMBSTONES, TOO_MANY_UNKNOWN_EVENTS, fold_controller_log, fold_log, key_state_at,
};
pub use history::{AuthoritativeLog, LogStore, LogUpdate, MemoryLogStore, authoritative_log};
pub use keys::{KeyAlgorithm, encode_key, try_decode_key, try_decode_key_in};
pub use limits::{
    DEFAULT_LEASE_SECONDS, MAX_EPOCH_EVENTS, MAX_EVENT_BYTES, MAX_EVENT_PARENTS,
    MAX_EVENT_SIGNATURES, MAX_FAILED_SIGNATURES, MAX_LOG_EVENTS,
};
pub use log::{ControllerLog, LOG_FORKED, LOG_NOT_AUTHORITATIVE, LOG_TOO_LARGE, MALFORMED_LOG};
pub use members::{
    ROTATE_NEEDS_SNAPSHOT, SNAPSHOT_DROPS_RETIRED_KEY, SNAPSHOT_MALFORMED,
    SNAPSHOT_MEMBER_DID_MISMATCH, SNAPSHOT_MEMBER_KEY_IS_ROOT,
};
pub use ordered::{OrderedMap, OrderedSet};
pub use policy::{
    CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS, MEMBER_PIN_ALGORITHMS,
};
pub use resolver::{ControllerResolver, FrozenResolver, LoadLog};
pub use state_resolver::{
    DID_METHOD, EPOCH_SATURATED, EffectiveMember, FoldedView, KEY_REVOKED, MEMBER_NOT_EFFECTIVE,
    MEMBER_NOT_HISTORIC, agreement_keys_from, deny_set_from, historic_member_from, list_members,
    member_from, signing_key_from,
};
pub use subject_revoke::subject_revoke_indices;
pub use supersede::{Duplicity, ResolveFailure, ResolveResult, resolve_branches};
