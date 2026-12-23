#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorReason {
    pub code: &'static str,
    pub name: &'static str,
}

pub const TOKEN_EXPIRED: ErrorReason = ErrorReason {
    code: "KK02",
    name: "TOKEN_EXPIRED",
};
pub const TOKEN_NOT_YET_VALID: ErrorReason = ErrorReason {
    code: "KK02",
    name: "TOKEN_NOT_YET_VALID",
};
pub const INVALID_TOKEN: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_TOKEN",
};
pub const INVALID_PAYLOAD: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_PAYLOAD",
};
pub const INVALID_SIGNATURE: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_SIGNATURE",
};
pub const UNSUPPORTED_TOKEN: ErrorReason = ErrorReason {
    code: "KK02",
    name: "UNSUPPORTED_TOKEN",
};
pub const UNSUPPORTED_ALGORITHM: ErrorReason = ErrorReason {
    code: "KK02",
    name: "UNSUPPORTED_ALGORITHM",
};
pub const INVALID_DID: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_DID",
};
pub const KEY_NOT_FOUND: ErrorReason = ErrorReason {
    code: "KK02",
    name: "KEY_NOT_FOUND",
};
pub const KEY_RELATIONSHIP_MISMATCH: ErrorReason = ErrorReason {
    code: "KK02",
    name: "KEY_RELATIONSHIP_MISMATCH",
};
pub const ISSUER_KEY_NOT_FOUND: ErrorReason = ErrorReason {
    code: "KK02",
    name: "ISSUER_KEY_NOT_FOUND",
};
pub const ISSUER_UNRESOLVABLE: ErrorReason = ErrorReason {
    code: "KK02",
    name: "ISSUER_UNRESOLVABLE",
};
pub const ISSUER_RESOLUTION_FAILED: ErrorReason = ErrorReason {
    code: "KK08",
    name: "ISSUER_RESOLUTION_FAILED",
};
pub const DID_DOCUMENT_MISSING: ErrorReason = ErrorReason {
    code: "KK06",
    name: "DID_DOCUMENT_MISSING",
};

pub const REASONS: &[ErrorReason] = &[
    TOKEN_EXPIRED,
    TOKEN_NOT_YET_VALID,
    INVALID_TOKEN,
    INVALID_PAYLOAD,
    INVALID_SIGNATURE,
    UNSUPPORTED_TOKEN,
    UNSUPPORTED_ALGORITHM,
    INVALID_DID,
    KEY_NOT_FOUND,
    KEY_RELATIONSHIP_MISMATCH,
    ISSUER_KEY_NOT_FOUND,
    ISSUER_UNRESOLVABLE,
    ISSUER_RESOLUTION_FAILED,
    DID_DOCUMENT_MISSING,
];
