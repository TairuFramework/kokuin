use std::time::{SystemTime, UNIX_EPOCH};

use kokuin_crypto::SIGNATURE_ALGORITHMS;

use serde_json::{Map, Value};
use sozai_codec::base64url;

use crate::cache::DIDCache;
use crate::json::{b64u_from_json, b64u_to_json, from_b64u};
use crate::method::{DIDMethodResolver, ResolveIssuerHeader};
use crate::resolve::{DIDResolver, ResolveIssuerParams, resolve_issuer};
use crate::schema::validate_signed_payload;
use crate::{KeyPurpose, SignatureAlgorithm, TokenError};

const FORMAT_ERROR: &str = "Invalid token format: expected 3 parts separated by dots";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignError(pub String);

pub trait TokenSigner {
    fn id(&self) -> &str;

    fn algorithm(&self) -> SignatureAlgorithm;

    fn kid(&self) -> Option<&str> {
        None
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct SignedToken {
    pub data: String,
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedToken {
    pub data: String,
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
    pub signature: String,
    pub public_key: Vec<u8>,
    pub verified_for: KeyPurpose,
    pub alg: SignatureAlgorithm,
}

pub fn sign_token(
    signer: &dyn TokenSigner,
    header: Map<String, Value>,
    payload: Map<String, Value>,
) -> Result<SignedToken, TokenError> {
    let id = signer.id();
    if let Some(iss) = payload.get("iss")
        && !iss.is_null()
        && iss.as_str() != Some(id)
    {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_PAYLOAD,
            "Invalid payload: issuer does not match signer",
        ));
    }
    let mut header = header;
    header.insert("typ".into(), "JWT".into());
    header.insert("alg".into(), signer.algorithm().as_str().into());
    if let Some(kid) = signer.kid() {
        header.insert("kid".into(), kid.into());
    }
    let mut payload = payload;
    payload.insert("iss".into(), id.into());
    let data = signing_input(&header, &payload)?;
    let signature = signer
        .sign(data.as_bytes())
        .map_err(|SignError(message)| TokenError::Invalid(message))?;
    Ok(SignedToken {
        data,
        header,
        payload,
        signature: base64url::encode(&signature),
    })
}

fn signing_input(
    header: &Map<String, Value>,
    payload: &Map<String, Value>,
) -> Result<String, TokenError> {
    Ok(format!(
        "{}.{}",
        b64u_from_json(&Value::Object(header.clone()))?,
        b64u_from_json(&Value::Object(payload.clone()))?
    ))
}

pub fn stringify_token(token: &SignedToken) -> Result<String, TokenError> {
    Ok(format!(
        "{}.{}",
        signing_input(&token.header, &token.payload)?,
        token.signature
    ))
}

fn require_object(value: Value, segment: &str) -> Result<Map<String, Value>, TokenError> {
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            format!("Invalid token format: {segment} is not a JSON object"),
        )),
    }
}

pub fn decode_signed_token(token: &str) -> Result<SignedToken, TokenError> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            FORMAT_ERROR,
        ));
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            FORMAT_ERROR,
        ));
    }
    Ok(SignedToken {
        data: format!("{header}.{payload}"),
        header: require_object(b64u_to_json(header)?, "header")?,
        payload: require_object(b64u_to_json(payload)?, "payload")?,
        signature: signature.to_owned(),
    })
}

#[derive(Clone, Copy, Default)]
pub struct VerifyOptions<'a> {
    pub algorithms: Option<&'a [SignatureAlgorithm]>,
    pub resolver: Option<&'a dyn DIDResolver>,
    pub cache: Option<&'a dyn DIDCache>,
    pub methods: &'a [&'a dyn DIDMethodResolver],
    pub audience: Option<&'a [&'a str]>,
    pub historic: bool,
    pub at_time: Option<f64>,
    pub clock_tolerance: f64,
}

struct CachedResolver<'a> {
    cache: &'a dyn DIDCache,
    resolver: Option<&'a dyn DIDResolver>,
}

impl DIDResolver for CachedResolver<'_> {
    fn resolve(&self, did: &str) -> Result<Option<Value>, String> {
        if let Some(doc) = self.cache.get(did) {
            return Ok(Some(doc));
        }
        match self.resolver {
            Some(resolver) => resolver.resolve(did),
            None => Ok(None),
        }
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as f64)
        .unwrap_or(0.0)
}

fn assert_time_claims_valid(
    payload: &Map<String, Value>,
    options: &VerifyOptions<'_>,
) -> Result<(), TokenError> {
    let time = options.at_time.unwrap_or_else(now);
    let tolerance = options.clock_tolerance;
    if let Some(exp) = payload.get("exp").and_then(Value::as_f64)
        && exp + tolerance < time
    {
        return Err(TokenError::refused(
            crate::error_registry::TOKEN_EXPIRED,
            "Token expired",
        ));
    }
    if let Some(nbf) = payload.get("nbf").and_then(Value::as_f64)
        && nbf - tolerance > time
    {
        return Err(TokenError::refused(
            crate::error_registry::TOKEN_NOT_YET_VALID,
            "Token not yet valid",
        ));
    }
    Ok(())
}

fn assert_audience_valid(
    payload: &Map<String, Value>,
    audience: Option<&[&str]>,
) -> Result<(), TokenError> {
    let Some(allowed) = audience else {
        return Ok(());
    };
    match payload.get("aud").and_then(Value::as_str) {
        Some(aud) if allowed.contains(&aud) => Ok(()),
        Some(aud) => Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            format!("Invalid token: audience \"{aud}\" not accepted"),
        )),
        None => Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            "Invalid token: audience missing not accepted",
        )),
    }
}

pub fn verify_token(
    token: &str,
    key_purpose: KeyPurpose,
    options: &VerifyOptions<'_>,
) -> Result<VerifiedToken, TokenError> {
    let parts: Vec<&str> = token.split('.').collect();
    let [encoded_header, encoded_payload, signature] = parts[..] else {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            FORMAT_ERROR,
        ));
    };

    let header = match b64u_to_json(encoded_header)? {
        Value::Object(header) if header.get("typ").and_then(Value::as_str) == Some("JWT") => header,
        Value::Null => {
            return Err(TokenError::InvalidType(
                "Cannot read properties of null (reading 'typ')".into(),
            ));
        }
        _ => {
            return Err(TokenError::refused(
                crate::error_registry::INVALID_TOKEN,
                "Invalid token header type",
            ));
        }
    };
    let alg = header.get("alg").and_then(Value::as_str);
    if alg == Some("none") {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            if options.audience.is_some() {
                "Invalid token: audience validation requires a signed token"
            } else {
                "Invalid token: unsigned tokens rejected, pass allowUnsigned to accept"
            },
        ));
    }
    if alg
        .and_then(|name| {
            kokuin_crypto::parse_jose(options.algorithms.unwrap_or(SIGNATURE_ALGORITHMS), name)
        })
        .is_none()
    {
        return Err(TokenError::refused(
            crate::error_registry::UNSUPPORTED_ALGORITHM,
            "Unsupported signature algorithm",
        ));
    }
    if header.get("kid").is_some_and(|kid| !kid.is_string()) {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            "Invalid token: malformed header",
        ));
    }

    let payload = b64u_to_json(encoded_payload)?;
    let signature_bytes = from_b64u(signature)?;
    let data = format!("{encoded_header}.{encoded_payload}");

    let payload = validate_signed_payload(payload)?;
    let iss = payload["iss"].as_str().unwrap_or_default();
    let issuer_header = ResolveIssuerHeader {
        kid: header.get("kid").cloned(),
    };
    let cached = options.cache.map(|cache| CachedResolver {
        cache,
        resolver: options.resolver,
    });
    let resolver = match &cached {
        Some(cached) => Some(cached as &dyn DIDResolver),
        None => options.resolver,
    };
    let resolved = resolve_issuer(
        iss,
        key_purpose,
        &issuer_header,
        &ResolveIssuerParams {
            algorithms: options.algorithms,
            resolver,
            methods: options.methods,
            historic: options.historic,
        },
    )?;
    if alg != Some(resolved.alg.as_str()) {
        return Err(TokenError::refused(
            crate::error_registry::INVALID_TOKEN,
            "Invalid token: header algorithm does not match issuer key",
        ));
    }
    if key_purpose == KeyPurpose::Authority && !resolved.alg.is_hybrid() {
        return Err(TokenError::invalid(
            "Authority payload requires a composite signature",
        ));
    }
    if key_purpose == KeyPurpose::Write && !resolved.alg.is_classical() {
        return Err(TokenError::invalid(
            "Write payload requires a classical signature",
        ));
    }
    if !kokuin_crypto::verify(
        resolved.alg,
        &signature_bytes,
        data.as_bytes(),
        &resolved.public_key,
    ) {
        return Err(TokenError::InvalidSignature);
    }
    if let (Some(cache), Some((short_form, doc))) = (options.cache, &resolved.peer4_doc) {
        cache.set(short_form, doc.as_value())?;
    }

    assert_time_claims_valid(&payload, options)?;
    assert_audience_valid(&payload, options.audience)?;
    Ok(VerifiedToken {
        data,
        header,
        payload,
        signature: signature.to_owned(),
        public_key: resolved.public_key,
        verified_for: key_purpose,
        alg: resolved.alg,
    })
}
