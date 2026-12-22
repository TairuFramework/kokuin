use kokuin_token::ErrorReason;

pub const CONTROLLER_LOG_FORKED: ErrorReason = ErrorReason {
    code: "KK06",
    name: "CONTROLLER_LOG_FORKED",
};
pub const CONTROLLER_LOG_NOT_AUTHORITATIVE: ErrorReason = ErrorReason {
    code: "KK06",
    name: "CONTROLLER_LOG_NOT_AUTHORITATIVE",
};
pub const CONTROLLER_LOG_DETACHED: ErrorReason = ErrorReason {
    code: "KK06",
    name: "CONTROLLER_LOG_DETACHED",
};
pub const CONTROLLER_LOG_TOO_LARGE: ErrorReason = ErrorReason {
    code: "KK02",
    name: "CONTROLLER_LOG_TOO_LARGE",
};
pub const CONTROLLER_UNKNOWN: ErrorReason = ErrorReason {
    code: "KK08",
    name: "CONTROLLER_UNKNOWN",
};

pub const REASONS: &[ErrorReason] = &[
    CONTROLLER_LOG_FORKED,
    CONTROLLER_LOG_NOT_AUTHORITATIVE,
    CONTROLLER_LOG_DETACHED,
    CONTROLLER_LOG_TOO_LARGE,
    CONTROLLER_UNKNOWN,
];
