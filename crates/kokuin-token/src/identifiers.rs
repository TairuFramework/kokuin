use crate::TokenError;

pub const CONTROLLER_DID_PREFIX: &str = "did:kokuin:";

pub fn is_controller_did(did: &str) -> bool {
    did.starts_with(CONTROLLER_DID_PREFIX)
}
pub(crate) const KEY_DID_PREFIX: &str = "did:key:";

pub fn is_key_did(did: &str) -> bool {
    did.starts_with(KEY_DID_PREFIX)
}

pub fn is_peer_did(did: &str) -> bool {
    did.starts_with("did:peer:")
}
pub use crate::peer4::{is_peer4_did, is_short_peer4_did};

pub fn assert_peer4_did(did: &str) -> Result<(), TokenError> {
    if is_peer4_did(did) {
        Ok(())
    } else {
        Err(TokenError::refused(
            crate::error_registry::INVALID_DID,
            "Invalid did:peer:4 DID",
        ))
    }
}

pub fn assert_controller_did(did: &str) -> Result<(), TokenError> {
    if is_controller_did(did) {
        Ok(())
    } else {
        Err(TokenError::invalid("Invalid controller DID"))
    }
}

pub fn assert_key_did(did: &str) -> Result<(), TokenError> {
    if is_key_did(did) {
        Ok(())
    } else {
        Err(TokenError::invalid("Invalid key DID"))
    }
}

pub(crate) fn has_did_prefix(value: &str) -> bool {
    value.starts_with("did:")
}
