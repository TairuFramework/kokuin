use crate::KeyPurpose;
use kokuin_crypto::SIGNATURE_ALGORITHMS;

use serde_json::Value;

use crate::json::dismantle;
use crate::method::{DIDMethodResolver, MethodError, ResolveIssuerHeader, find_method_resolver};
use crate::multibase::{self, js_length};
use crate::peer4::{self, DEFAULT_MAX_DOC_SIZE, DIDDoc};
use crate::{SignatureAlgorithm, TokenError, did_key};

pub trait DIDResolver {
    fn resolve(&self, did: &str) -> Result<Option<Value>, String>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedIssuer {
    pub alg: SignatureAlgorithm,
    pub public_key: Vec<u8>,
    pub peer4_doc: Option<(String, DIDDoc)>,
}

#[derive(Clone, Copy, Default)]
pub struct ResolveIssuerParams<'a> {
    pub algorithms: Option<&'a [SignatureAlgorithm]>,
    pub resolver: Option<&'a dyn DIDResolver>,
    pub methods: &'a [&'a dyn DIDMethodResolver],
    pub historic: bool,
}

fn from_method(error: MethodError) -> TokenError {
    match error {
        MethodError::IssuerKeyNotFound(message) => TokenError::IssuerKeyNotFound(message),
        MethodError::Refused { message, .. } => TokenError::ResolutionFailed(message),
        MethodError::Unresolvable(message) => TokenError::ResolutionFailed(message),
    }
}

pub fn resolve_issuer(
    iss: &str,
    key_purpose: KeyPurpose,
    header: &ResolveIssuerHeader,
    params: &ResolveIssuerParams<'_>,
) -> Result<ResolvedIssuer, TokenError> {
    let table = params.algorithms.unwrap_or(SIGNATURE_ALGORITHMS);
    if key_purpose == KeyPurpose::Write && crate::is_controller_did(iss) {
        return Err(TokenError::invalid("Controller has no write key"));
    }
    if peer4::is_peer4_did(iss) && !crate::is_short_peer4_did(iss) {
        let (short_form, doc) = peer4::validate_long_form(iss)?;
        let (alg, public_key) = resolve_kid_or_auth(table, &doc, header.kid.as_ref(), key_purpose)?;
        return Ok(ResolvedIssuer {
            alg,
            public_key,
            peer4_doc: Some((short_form, doc)),
        });
    }
    if crate::is_key_did(iss) {
        if key_purpose != KeyPurpose::Write {
            return Err(TokenError::invalid(
                "Authority payload requires a did:peer:4 or controller issuer",
            ));
        }
        let (alg, public_key) = did_key::decode_in(table, iss)?;
        return Ok(ResolvedIssuer {
            alg,
            public_key,
            peer4_doc: None,
        });
    }
    if let Some(method) = find_method_resolver(params.methods, iss) {
        let resolved = if params.historic {
            method.resolve_historic(iss, header).ok_or_else(|| {
                TokenError::UnresolvableIssuer(format!(
                    "DID method {} cannot resolve historic keys: {iss}",
                    method.method()
                ))
            })?
        } else {
            method.resolve(iss, header)
        }
        .map_err(from_method)?;
        if crate::is_controller_did(iss) && !resolved.alg.is_hybrid() {
            return Err(TokenError::invalid(
                "Authority payload requires a composite signature",
            ));
        }
        return Ok(ResolvedIssuer {
            alg: resolved.alg,
            public_key: resolved.public_key,
            peer4_doc: None,
        });
    }

    if peer4::is_peer4_did(iss) {
        let short_form = peer4::short_form(iss)?;
        let unknown = || TokenError::UnresolvableIssuer(format!("Unknown DID: {short_form}"));
        let Some(resolver) = params.resolver else {
            return Err(unknown());
        };
        let doc = match resolver.resolve(&short_form) {
            Ok(Some(doc)) if !doc.is_null() => doc,
            Ok(_) => return Err(TokenError::DocumentMissing(short_form)),
            Err(_) => {
                return Err(TokenError::ResolutionFailed(format!(
                    "Unknown DID: {short_form}"
                )));
            }
        };
        if let Err(error) = peer4::assert_doc_within_max_size(&doc, DEFAULT_MAX_DOC_SIZE) {
            dismantle(doc);
            return Err(TokenError::ResolutionFailed(error.to_string()));
        }
        let unusable = |error: TokenError| TokenError::ResolutionFailed(error.to_string());
        if peer4::encode(&doc).map_err(unusable)?.short_form != short_form {
            return Err(TokenError::UnresolvableIssuer(
                "DIDResolver: short form/doc hash mismatch".into(),
            ));
        }
        let doc = DIDDoc::new(doc).map_err(unusable)?;
        let (alg, public_key) = resolve_kid_or_auth(table, &doc, header.kid.as_ref(), key_purpose)?;
        return Ok(ResolvedIssuer {
            alg,
            public_key,
            peer4_doc: Some((short_form, doc)),
        });
    }

    Err(TokenError::UnresolvableIssuer(format!(
        "Unknown DID: {iss}"
    )))
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number
            .as_f64()
            .and_then(|number| sozai_json::canonical::format_number(number).ok())
            .unwrap_or_else(|| number.to_string()),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".into(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

fn resolve_kid_or_auth(
    table: &[SignatureAlgorithm],
    doc: &DIDDoc,
    kid: Option<&Value>,
    key_purpose: KeyPurpose,
) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    crate::document::validate_multi_key_document(doc.as_value())?;
    let relationship = match key_purpose {
        KeyPurpose::Write => "authentication",
        KeyPurpose::Authority => "assertionMethod",
    };
    let refs = doc.as_value()[relationship].as_array().unwrap();
    let kid = kid.unwrap_or(&refs[0]);
    if doc.verification_method(kid).is_none() {
        return Err(TokenError::refused(
            crate::error_registry::KEY_NOT_FOUND,
            format!("KidNotFound: {}", js_string(kid)),
        ));
    }
    if !refs.contains(kid) {
        return Err(TokenError::KeyRelationship(format!(
            "resolveIssuer: kid {} is not an {relationship} method",
            js_string(kid)
        )));
    }
    resolve_kid_from_doc(table, doc, kid)
}

fn resolve_kid_from_doc(
    table: &[SignatureAlgorithm],
    doc: &DIDDoc,
    kid: &Value,
) -> Result<(SignatureAlgorithm, Vec<u8>), TokenError> {
    let Some(key) = doc.verification_method(kid) else {
        return Err(TokenError::refused(
            crate::error_registry::KEY_NOT_FOUND,
            format!("KidNotFound: {}", js_string(kid)),
        ));
    };
    if js_length(key) > did_key::max_encoded_key(table) {
        return Err(TokenError::invalid(
            "Invalid verification method: key too large",
        ));
    }
    let resolved = did_key::algorithm_and_public_key_in(table, &multibase::decode(key)?)
        .ok_or_else(|| TokenError::invalid("Unsupported verification method codec"))?;
    if js_length(key) > resolved.0.descriptor().max_encoded_key {
        return Err(TokenError::invalid(
            "Invalid verification method: key too large",
        ));
    }
    Ok(resolved)
}

pub fn normalize_did(did: &str) -> String {
    peer4::short_form(did).unwrap_or_else(|_| did.to_owned())
}
