//! The revocation checker: `src/revocation.ts`.

use kokuin_token::{
    DIDCache, DIDMethodResolver, DIDResolver, TokenError, VerifiedToken, VerifyOptions,
    decode_signed_token, find_method_resolver, normalize_did, verify_token,
};
use serde_json::{Map, Value};

use crate::audience::method_error;
use crate::{CapabilityError, RevocationCheck};

/// A token whose `jti` is present and not a string.
pub const JTI_NOT_STRING: &str = "Invalid token: jti must be a string";

/// Where revocation records are filed (TS `RevocationBackend.get`).
pub trait RevocationLookup {
    /// The raw record JWT `issuer` (normalized) signed for `jti`. An `Err` is a backend fault.
    /// A record that does not decode reads as absent, as in the delegation backend.
    fn get(&self, jti: &str, issuer: &str) -> Result<Option<String>, CapabilityError>;
}

/// How a record's issuer is resolved (TS `RevocationOptions`).
#[derive(Clone, Copy, Default)]
pub struct RevocationVerify<'a> {
    /// DID methods (`did:kokuin:`): issuer keys and deny sets.
    pub methods: &'a [&'a dyn DIDMethodResolver],
    /// Resolves did:peer:4 short forms.
    pub resolver: Option<&'a dyn DIDResolver>,
    /// did:peer:4 documents, read before the resolver.
    pub cache: Option<&'a dyn DIDCache>,
}

/// Refuses a token its issuer revoked (TS `createRevocationChecker`).
pub struct RevocationChecker<'a> {
    lookup: &'a dyn RevocationLookup,
    verify: RevocationVerify<'a>,
}

impl<'a> RevocationChecker<'a> {
    /// A checker reading records from `lookup`, verified with `verify`.
    pub fn new(lookup: &'a dyn RevocationLookup, verify: RevocationVerify<'a>) -> Self {
        Self { lookup, verify }
    }
}

impl RevocationChecker<'_> {
    /// Verify a record against every key its issuer ever held (`historic`): it is a past-minted
    /// artefact, so a routine rotation must not read as "not revoked". Time claims are checked
    /// against now, as in TS.
    fn verify_record(&self, record: &str) -> Result<VerifiedToken, TokenError> {
        verify_token(
            record,
            &VerifyOptions {
                methods: self.verify.methods,
                resolver: self.verify.resolver,
                cache: self.verify.cache,
                historic: true,
                ..VerifyOptions::default()
            },
        )
    }

    /// `namesADeniedKey`: the record names a key its issuer published and has since denied.
    /// Producing it needed that key's private half, so it still revokes. Only a method with a deny
    /// set can answer; a deny set it cannot produce fails closed.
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

/// `revokesJTI`: the payload states a revocation of `jti`. A record is evidence only about the
/// one token it names, whatever `jti` it was filed under.
fn revokes_jti(payload: &Map<String, Value>, jti: &str) -> bool {
    payload.get("rev") == Some(&Value::Bool(true))
        && payload.get("jti").and_then(Value::as_str) == Some(jti)
}

/// The token's issuer. A verified payload always has a string one.
fn issuer_of(payload: &Map<String, Value>) -> Result<&str, CapabilityError> {
    match payload.get("iss") {
        Some(Value::String(iss)) => Ok(iss),
        Some(_) => Err(TokenError::Validation(
            "Validation failed for schema object (/iss type)".into(),
        )
        .into()),
        None => Err(TokenError::Validation(
            "Validation failed for schema object (/ required)".into(),
        )
        .into()),
    }
}

impl RevocationCheck for RevocationChecker<'_> {
    fn check(&self, token: &VerifiedToken, _raw: &str) -> Result<(), CapabilityError> {
        let jti = match token.payload.get("jti") {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::String(jti)) => jti.as_str(),
            // Records are filed under a string `jti`: any other value fails closed.
            Some(_) => return Err(CapabilityError::invalid(JTI_NOT_STRING)),
        };
        let issuer = normalize_did(issuer_of(&token.payload)?);
        // Ask for this token's issuer only: no other identity's record could revoke it.
        let Some(record) = self.lookup.get(jti, &issuer)? else {
            return Ok(());
        };
        // Re-verified at the point of use: the lookup may return an unverified record.
        let error = match self.verify_record(&record) {
            // Only the token's issuer may revoke it, and only by a revocation of this `jti`.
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
        // An invalidly signed record is evidence of nothing and is ignored. A record that does not
        // decode, names no string issuer or does not revoke this `jti` could not revoke this token
        // even verified, so it is ignored too.
        let Ok(unverified) = decode_signed_token(&record) else {
            return Ok(());
        };
        let Some(record_issuer) = unverified.payload.get("iss").and_then(Value::as_str) else {
            return Ok(());
        };
        if !revokes_jti(&unverified.payload, jti) {
            return Ok(());
        }
        // Gated on the unverified `iss` naming this token's issuer: otherwise the lookup could deny
        // any capability with a record naming an issuer it invented.
        if normalize_did(record_issuer) != issuer {
            return Ok(());
        }
        match error {
            // The record may be genuine and cannot be checked: fail closed.
            TokenError::UnresolvableIssuer(_) => Err(error.into()),
            TokenError::IssuerKeyNotFound(_)
                if self.names_a_denied_key(&unverified.header, &unverified.payload)? =>
            {
                Err(CapabilityError::Revoked { jti: jti.into() })
            }
            _ => Ok(()),
        }
    }
}
