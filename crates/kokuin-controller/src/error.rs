use kokuin_token::ErrorReason;
use std::fmt;

use kokuin_token::MethodError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerError {
    Refused {
        reason: ErrorReason,
        message: String,
    },
    Error(String),
    TypeError(String),
    IssuerKeyNotFound(String),
}

impl ControllerError {
    pub fn reason(&self) -> Option<ErrorReason> {
        Some(match self {
            Self::Refused { reason, .. } => *reason,
            Self::IssuerKeyNotFound(_) => kokuin_token::error_registry::ISSUER_KEY_NOT_FOUND,
            Self::Error(_) | Self::TypeError(_) => return None,
        })
    }

    pub(crate) fn refused(reason: ErrorReason, message: impl Into<String>) -> Self {
        Self::Refused {
            reason,
            message: message.into(),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Refused { .. } => "CodedError",
            Self::Error(_) => "Error",
            Self::TypeError(_) => "TypeError",
            Self::IssuerKeyNotFound(_) => "IssuerKeyNotFoundError",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Refused { message, .. }
            | Self::Error(message)
            | Self::TypeError(message)
            | Self::IssuerKeyNotFound(message) => message,
        }
    }

    pub(crate) fn plain(message: impl Into<String>) -> Self {
        Self::Error(message.into())
    }

    pub(crate) fn key_not_found(message: impl Into<String>) -> Self {
        Self::IssuerKeyNotFound(message.into())
    }
}

impl fmt::Display for ControllerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ControllerError {}

impl From<ControllerError> for MethodError {
    fn from(error: ControllerError) -> Self {
        match error {
            ControllerError::IssuerKeyNotFound(message) => Self::IssuerKeyNotFound(message),
            ControllerError::Refused { reason, message } => Self::Refused { reason, message },
            ControllerError::Error(message) | ControllerError::TypeError(message) => {
                Self::Unresolvable(message)
            }
        }
    }
}
