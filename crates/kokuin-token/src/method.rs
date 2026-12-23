use std::collections::BTreeSet;

use serde_json::Value;

use crate::SignatureAlgorithm;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolveIssuerHeader {
    pub kid: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSigningKey {
    pub alg: SignatureAlgorithm,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberQuery {
    pub did: String,
    pub add: String,
    pub generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedMember {
    pub leaf_key: ResolvedSigningKey,
    pub authority_key: ResolvedSigningKey,
    pub lease: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedHistoricMember {
    pub member: ResolvedMember,
    pub removed: bool,
}

pub use kokuin_crypto::AgreementAlgorithm;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAgreementKey {
    pub alg: AgreementAlgorithm,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MethodError {
    IssuerKeyNotFound(String),
    Unresolvable(String),
    Refused {
        reason: crate::ErrorReason,
        message: String,
    },
}

impl MethodError {
    pub fn reason(&self) -> Option<crate::ErrorReason> {
        match self {
            Self::IssuerKeyNotFound(_) => Some(crate::error_registry::ISSUER_KEY_NOT_FOUND),
            Self::Refused { reason, .. } => Some(*reason),
            Self::Unresolvable(_) => None,
        }
    }
}

pub trait DIDMethodResolver {
    fn method(&self) -> &str;

    fn resolve(
        &self,
        did: &str,
        header: &ResolveIssuerHeader,
    ) -> Result<ResolvedSigningKey, MethodError>;

    fn resolve_historic(
        &self,
        _did: &str,
        _header: &ResolveIssuerHeader,
    ) -> Option<Result<ResolvedSigningKey, MethodError>> {
        None
    }

    fn resolve_agreement_key(
        &self,
        _did: &str,
    ) -> Option<Result<Vec<ResolvedAgreementKey>, MethodError>> {
        None
    }

    fn resolve_deny_set(&self, _did: &str) -> Option<Result<BTreeSet<String>, MethodError>> {
        None
    }

    fn resolve_member(
        &self,
        _subject: &str,
        _member: &MemberQuery,
    ) -> Option<Result<ResolvedMember, MethodError>> {
        None
    }

    fn resolve_member_historic(
        &self,
        _subject: &str,
        _member: &MemberQuery,
    ) -> Option<Result<ResolvedHistoricMember, MethodError>> {
        None
    }
}

pub fn find_method_resolver<'a>(
    registry: &[&'a dyn DIDMethodResolver],
    did: &str,
) -> Option<&'a dyn DIDMethodResolver> {
    let mut parts = did.split(':');
    let (Some("did"), Some(method), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    registry
        .iter()
        .copied()
        .find(|resolver| resolver.method() == method)
}
