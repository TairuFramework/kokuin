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
mod public_key;
pub use public_key::{KeyAlgorithm, encode_public_key};
pub mod peer4;
mod resolve;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    Write,
    Authority,
}
mod identifiers;
use identifiers::KEY_DID_PREFIX;
pub use identifiers::{
    CONTROLLER_DID_PREFIX, assert_controller_did, assert_device_did, assert_key_did,
    is_controller_did, is_device_did, is_key_did, is_peer_did, is_short_device_did,
};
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

pub const DEVICE_WRITE_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Ed25519;
pub const DEVICE_AUTHORITY_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Composite;
pub const DEVICE_AGREEMENT_ALGORITHM: AgreementAlgorithm = AgreementAlgorithm::X_WING;
const DID_ES256_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Es256;

pub const MEMBER_PIN_ALGORITHMS: &[SignatureAlgorithm] = &[DEVICE_WRITE_ALGORITHM];

pub const DID_SIGNING_ALGORITHMS: &[SignatureAlgorithm] =
    &[DEVICE_WRITE_ALGORITHM, DID_ES256_ALGORITHM];
