use crate::ErrorReason;
use crate::error_registry as reasons;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    Refused {
        reason: ErrorReason,
        message: String,
    },
    InvalidSignature,
    MalformedDocument(String),
    UnresolvableIssuer(String),
    ResolutionFailed(String),
    DocumentMissing(String),
    IssuerKeyNotFound(String),
    InvalidUTF8,
    InvalidType(String),
    InvalidJSON(String),
    Validation(String),
    Invalid(String),
    KeyRelationship(String),
}

impl TokenError {
    pub fn reason(&self) -> Option<ErrorReason> {
        Some(match self {
            Self::Refused { reason, .. } => *reason,
            Self::InvalidSignature => reasons::INVALID_SIGNATURE,
            Self::KeyRelationship(_) => reasons::KEY_RELATIONSHIP_MISMATCH,
            Self::IssuerKeyNotFound(_) => reasons::ISSUER_KEY_NOT_FOUND,
            Self::DocumentMissing(_) => reasons::DID_DOCUMENT_MISSING,
            Self::UnresolvableIssuer(_) => reasons::ISSUER_UNRESOLVABLE,
            Self::ResolutionFailed(_) => reasons::ISSUER_RESOLUTION_FAILED,
            Self::MalformedDocument(_)
            | Self::InvalidUTF8
            | Self::InvalidType(_)
            | Self::InvalidJSON(_)
            | Self::Validation(_)
            | Self::Invalid(_) => return None,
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
            Self::KeyRelationship(_) => "KeyRelationshipError",
            Self::MalformedDocument(_) => "MalformedDocumentError",
            Self::InvalidSignature | Self::Invalid(_) => "Error",
            Self::DocumentMissing(_) => "DIDDocumentMissingError",
            Self::UnresolvableIssuer(_) | Self::ResolutionFailed(_) => "UnresolvableIssuerError",
            Self::IssuerKeyNotFound(_) => "IssuerKeyNotFoundError",
            Self::InvalidUTF8 | Self::InvalidType(_) => "TypeError",
            Self::InvalidJSON(_) => "SyntaxError",
            Self::Validation(_) => "AggregateError",
        }
    }

    pub fn is_unresolvable_issuer(&self) -> bool {
        matches!(
            self,
            Self::UnresolvableIssuer(_) | Self::ResolutionFailed(_) | Self::DocumentMissing(_)
        )
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocumentMissing(short_form) => write!(f, "DID document missing: {short_form}"),
            Self::InvalidSignature => f.write_str("Invalid signature"),
            Self::InvalidUTF8 => f.write_str("The encoded data was not valid for encoding utf-8"),
            Self::Refused { message, .. }
            | Self::ResolutionFailed(message)
            | Self::MalformedDocument(message)
            | Self::UnresolvableIssuer(message)
            | Self::IssuerKeyNotFound(message)
            | Self::InvalidType(message)
            | Self::InvalidJSON(message)
            | Self::Validation(message)
            | Self::KeyRelationship(message)
            | Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for TokenError {}
