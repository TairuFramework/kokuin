use kokuin_token::ErrorReason;

pub const INVALID_CAPABILITY: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_CAPABILITY",
};
pub const DENY_SET_UNAVAILABLE: ErrorReason = ErrorReason {
    code: "KK08",
    name: "DENY_SET_UNAVAILABLE",
};
pub const CAPABILITY_EXPIRED: ErrorReason = ErrorReason {
    code: "KK02",
    name: "CAPABILITY_EXPIRED",
};
pub const INVALID_PATTERN: ErrorReason = ErrorReason {
    code: "KK02",
    name: "INVALID_PATTERN",
};
pub const TOKEN_REVOKED: ErrorReason = ErrorReason {
    code: "KK02",
    name: "TOKEN_REVOKED",
};

pub const REASONS: &[ErrorReason] = &[
    INVALID_CAPABILITY,
    DENY_SET_UNAVAILABLE,
    CAPABILITY_EXPIRED,
    INVALID_PATTERN,
    TOKEN_REVOKED,
];
