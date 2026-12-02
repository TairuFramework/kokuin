#![forbid(unsafe_code)]
//! A Rust port of the apply-time checks of `@kokuin/capability`.
//!
//! It matches the TS package on the golden vectors in
//! `packages/capability/test/golden/capability.json`.

mod audience;
mod chain;
mod error;
mod js;
mod member;
mod patterns;
mod revocation;
mod time;

pub use audience::{AUDIENCE_REVOKED, DENY_SET_UNAVAILABLE};
pub use chain::{
    ChainOptions, DEFAULT_MAX_DELEGATION_DEPTH, RevocationCheck, check_capability,
    check_delegation_chain,
};
pub use error::CapabilityError;
pub use member::{
    DEFAULT_MEMBER_GRANT_LIFETIME, MEMBER_GRANT_KEY_MISMATCH, MEMBER_GRANT_NO_IAT,
    MEMBER_GRANT_NO_RESOLVER, MEMBER_GRANT_NOT_MEMBER, MEMBER_GRANT_PAST_LEASE,
    MEMBER_GRANT_TOO_LONG,
};
pub use patterns::{Permission, assert_valid_pattern, has_permission, is_match};
pub use revocation::{
    ISS_NOT_STRING, JTI_NOT_STRING, RevocationChecker, RevocationLookup, RevocationVerify,
};
