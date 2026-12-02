//! The error every fallible function in this crate returns.

use std::fmt;

use kokuin_token::TokenError;

/// A capability failure.
///
/// The variants follow the errors `@kokuin/capability` throws, so a caller (and the golden tests)
/// can match the TS category by [`CapabilityError::name`] and the TS text by
/// [`CapabilityError::message`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    /// A token, DID or document failure from `@kokuin/token`, reported under its own name.
    Token(TokenError),
    /// The issuer revoked the token with this `jti` (`TokenRevokedError`).
    Revoked { jti: String },
    /// The revocation lookup itself failed: a plain `Error` carrying the backend's message.
    Backend(String),
    /// Any other failure: a plain `Error` carrying the TS message.
    Invalid(String),
}

impl CapabilityError {
    /// The JavaScript error name `@kokuin/capability` reports for this failure.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Token(error) => error.name(),
            Self::Revoked { .. } => "TokenRevokedError",
            Self::Backend(_) | Self::Invalid(_) => "Error",
        }
    }

    /// The JavaScript error message `@kokuin/capability` reports for this failure.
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
            Self::Backend(message) | Self::Invalid(message) => f.write_str(message),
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
