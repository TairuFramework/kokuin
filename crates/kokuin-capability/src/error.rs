use crate::error_registry as reasons;
use kokuin_token::ErrorReason;
use std::fmt;

use kokuin_token::TokenError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    Refused {
        reason: ErrorReason,
        message: String,
    },
    Token(TokenError),
    Revoked {
        jti: String,
    },
    Backend(String),
    Invalid(String),
}

impl CapabilityError {
    pub fn reason(&self) -> Option<ErrorReason> {
        Some(match self {
            Self::Refused { reason, .. } => *reason,
            Self::Token(error) => return error.reason(),
            Self::Revoked { .. } => reasons::TOKEN_REVOKED,
            Self::Backend(_) | Self::Invalid(_) => return None,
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
            Self::Token(error) => error.name(),
            Self::Revoked { .. } => "TokenRevokedError",
            Self::Backend(_) | Self::Invalid(_) => "Error",
        }
    }

    pub fn message(&self) -> String {
        self.to_string()
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}

impl From<TokenError> for CapabilityError {
    fn from(error: TokenError) -> Self {
        Self::Token(error)
    }
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),
            Self::Revoked { jti } => write!(f, "Token revoked: {jti}"),
            Self::Refused { message, .. } | Self::Backend(message) | Self::Invalid(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for CapabilityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Token(error) => Some(error),
            _ => None,
        }
    }
}
