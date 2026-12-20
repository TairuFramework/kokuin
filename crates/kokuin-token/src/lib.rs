#![forbid(unsafe_code)]

mod cache;
pub mod denial;
pub mod did_key;
pub mod document;
mod ordered;
pub use denial::document_denied;
pub use ordered::OrderedSet;
mod error;
mod json;
mod method;
pub mod multibase;
pub mod payload_type;
pub mod peer4;
mod resolve;
pub use payload_type::{PayloadType, SignerKind};
mod schema;
mod token;

pub use cache::{DEFAULT_MAX_ENTRIES, DIDCache, InMemoryDIDCache};
pub use error::TokenError;
pub use method::{
    AgreementAlgorithm, DIDMethodResolver, MemberQuery, MethodError, ResolveIssuerHeader,
    ResolvedAgreementKey, ResolvedHistoricMember, ResolvedMember, ResolvedSigningKey,
    find_method_resolver,
};
pub use resolve::{
    DIDResolver, ResolveIssuerParams, ResolvedIssuer, normalize_did, resolve_issuer,
};
pub use schema::validate_did_doc;
pub use token::{
    SignError, SignedToken, TokenSigner, VerifiedToken, VerifyOptions, decode_signed_token,
    sign_token, stringify_token, verify_token,
};

pub type SignatureAlgorithm = kokuin_crypto::Algorithm;

pub const MEMBER_PIN_ALGORITHMS: &[SignatureAlgorithm] = &[SignatureAlgorithm::Ed25519];

pub const DID_SIGNING_ALGORITHMS: &[SignatureAlgorithm] =
    &[SignatureAlgorithm::Ed25519, SignatureAlgorithm::Es256];
