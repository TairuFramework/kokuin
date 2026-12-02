#![forbid(unsafe_code)]
//! A Rust port of the apply-time checks of `@kokuin/capability`.
//!
//! It matches the TS package on the golden vectors in
//! `packages/capability/test/golden/capability.json`.

mod error;
mod patterns;

pub use error::CapabilityError;
pub use patterns::{Permission, assert_valid_pattern, has_permission, is_match};
