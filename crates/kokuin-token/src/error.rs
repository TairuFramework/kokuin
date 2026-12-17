use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    InvalidSignature,
    MalformedDocument(String),
    UnresolvableIssuer(String),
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
    pub fn name(&self) -> &'static str {
        match self {
            Self::KeyRelationship(_) => "KeyRelationshipError",
            Self::MalformedDocument(_) => "MalformedDocumentError",
            Self::InvalidSignature | Self::Invalid(_) => "Error",
            Self::DocumentMissing(_) => "DIDDocumentMissingError",
            Self::UnresolvableIssuer(_) => "UnresolvableIssuerError",
            Self::IssuerKeyNotFound(_) => "IssuerKeyNotFoundError",
            Self::InvalidUTF8 | Self::InvalidType(_) => "TypeError",
            Self::InvalidJSON(_) => "SyntaxError",
            Self::Validation(_) => "AggregateError",
        }
    }

    pub fn is_unresolvable_issuer(&self) -> bool {
        matches!(self, Self::UnresolvableIssuer(_) | Self::DocumentMissing(_))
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
            Self::MalformedDocument(message)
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
