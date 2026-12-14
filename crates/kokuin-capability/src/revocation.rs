use kokuin_token::{
    DIDCache, DIDMethodResolver, DIDResolver, TokenError, VerifiedToken, VerifyOptions,
    decode_signed_token, find_method_resolver, normalize_did, verify_token,
};
use serde_json::{Map, Value};

use crate::audience::method_error;
use crate::{CapabilityError, RevocationCheck};

pub const JTI_NOT_STRING: &str = "Invalid token: jti must be a string";

pub const ISS_NOT_STRING: &str = "Invalid token: iss must be a string";

pub trait RevocationLookup {
    fn get(&self, jti: &str, issuer: &str) -> Result<Option<String>, CapabilityError>;
}

#[derive(Clone, Copy, Default)]
pub struct RevocationVerify<'a> {
    pub methods: &'a [&'a dyn DIDMethodResolver],
    pub resolver: Option<&'a dyn DIDResolver>,
    pub cache: Option<&'a dyn DIDCache>,
}

pub struct RevocationChecker<'a> {
    lookup: &'a dyn RevocationLookup,
    verify: RevocationVerify<'a>,
}

impl<'a> RevocationChecker<'a> {
    pub fn new(lookup: &'a dyn RevocationLookup, verify: RevocationVerify<'a>) -> Self {
        Self { lookup, verify }
    }
}

impl RevocationChecker<'_> {
    fn verify_record(&self, record: &str) -> Result<VerifiedToken, TokenError> {
        let decoded = decode_signed_token(record)?;
        let payload_type = if decoded
            .payload
            .get("iss")
            .and_then(Value::as_str)
            .is_some_and(|iss| iss.starts_with("did:kokuin:"))
        {
            kokuin_token::PayloadType::Controller
        } else {
            kokuin_token::PayloadType::CapRevocation
        };
        verify_token(
            record,
            payload_type,
            &VerifyOptions {
                methods: self.verify.methods,
                resolver: self.verify.resolver,
                cache: self.verify.cache,
                historic: true,
                ..VerifyOptions::default()
            },
        )
    }

    fn names_a_denied_key(
        &self,
        header: &Map<String, Value>,
        payload: &Map<String, Value>,
    ) -> Result<bool, CapabilityError> {
        let (Some(kid), Some(iss)) = (
            header.get("kid").and_then(Value::as_str),
            payload.get("iss").and_then(Value::as_str),
        ) else {
            return Ok(false);
        };
        let Some(resolver) = find_method_resolver(self.verify.methods, iss) else {
            return Ok(false);
        };
        match resolver.resolve_deny_set(iss) {
            None => Ok(false),
            Some(denied) => Ok(denied.map_err(method_error)?.contains(kid)),
        }
    }
}

fn revokes_jti(payload: &Map<String, Value>, jti: &str) -> bool {
    payload.get("rev") == Some(&Value::Bool(true))
        && payload.get("jti").and_then(Value::as_str) == Some(jti)
}

fn issuer_of(payload: &Map<String, Value>) -> Result<&str, CapabilityError> {
    match payload.get("iss") {
        Some(Value::String(iss)) => Ok(iss),
        _ => Err(CapabilityError::invalid(ISS_NOT_STRING)),
    }
}

impl RevocationCheck for RevocationChecker<'_> {
    fn check(&self, token: &VerifiedToken, _raw: &str) -> Result<(), CapabilityError> {
        let jti = match token.payload.get("jti") {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::String(jti)) => jti.as_str(),
            Some(_) => return Err(CapabilityError::invalid(JTI_NOT_STRING)),
        };
        let issuer = normalize_did(issuer_of(&token.payload)?);
        let Some(record) = self.lookup.get(jti, &issuer)? else {
            return Ok(());
        };
        let error = match self.verify_record(&record) {
            Ok(verified) => {
                return if revokes_jti(&verified.payload, jti)
                    && issuer_of(&verified.payload).map(normalize_did).as_deref() == Ok(&issuer)
                {
                    Err(CapabilityError::Revoked { jti: jti.into() })
                } else {
                    Ok(())
                };
            }
            Err(error) => error,
        };
        let Ok(unverified) = decode_signed_token(&record) else {
            return Ok(());
        };
        let Some(record_issuer) = unverified.payload.get("iss").and_then(Value::as_str) else {
            return Ok(());
        };
        if !revokes_jti(&unverified.payload, jti) {
            return Ok(());
        }
        if normalize_did(record_issuer) != issuer {
            return Ok(());
        }
        match error {
            _ if error.is_unresolvable_issuer() => Err(error.into()),
            TokenError::IssuerKeyNotFound(_)
                if self.names_a_denied_key(&unverified.header, &unverified.payload)? =>
            {
                Err(CapabilityError::Revoked { jti: jti.into() })
            }
            _ => Ok(()),
        }
    }
}
