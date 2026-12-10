use kokuin_crypto::{AGREEMENT_ALGORITHMS, AgreementAlgorithm};
use serde_json::Value;

use crate::TokenError;
use crate::json::{canonical, check_value_depth, parse, to_utf8};
use crate::multibase::{self, js_length, multihash_sha256, verify_multihash};
use crate::schema::validate_did_doc;

const PREFIX: &str = "did:peer:4";
pub(crate) const JSON_MULTICODEC: [u8; 2] = [0x80, 0x04];

pub const DEFAULT_MAX_DOC_SIZE: usize = 4 * 1024;
const MIN_VERIFICATION_METHOD_BYTES: usize = 40;
const BASE58_EXPANSION: f64 = 1.3658;
const MAX_HASH_ENCODED: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreementKey {
    pub alg: AgreementAlgorithm,
    pub public_key: Vec<u8>,
    pub encoded: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DIDDoc(Value);

impl DIDDoc {
    pub fn new(value: Value) -> Result<Self, TokenError> {
        if validate_did_doc(&value) {
            Ok(Self(value))
        } else {
            Err(TokenError::invalid(
                "did:peer:4 doc failed schema validation",
            ))
        }
    }

    pub fn as_value(&self) -> &Value {
        &self.0
    }

    pub fn into_value(self) -> Value {
        self.0
    }

    fn strings(&self, key: &str) -> impl Iterator<Item = &str> {
        self.0[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    }

    pub fn authentication(&self) -> impl Iterator<Item = &str> {
        self.strings("authentication")
    }

    pub(crate) fn has_authentication(&self) -> bool {
        self.0.get("authentication").is_some()
    }

    pub fn key_agreement(&self) -> impl Iterator<Item = &str> {
        self.strings("keyAgreement")
    }

    pub fn agreement_key(&self) -> Option<AgreementKey> {
        let max_encoded = AGREEMENT_ALGORITHMS
            .iter()
            .map(|algorithm| algorithm.descriptor().max_encoded_key)
            .max()
            .unwrap_or(0);
        self.key_agreement().find_map(|fragment| {
            let encoded = self.verification_method(&Value::String(fragment.to_owned()))?;
            if js_length(encoded) > max_encoded {
                return None;
            }
            let bytes = multibase::decode(encoded).ok()?;
            AGREEMENT_ALGORITHMS.iter().find_map(|algorithm| {
                let descriptor = algorithm.descriptor();
                if js_length(encoded) > descriptor.max_encoded_key {
                    return None;
                }
                let public_key = bytes.strip_prefix(descriptor.multicodec)?;
                if public_key.len() != descriptor.public_key_length {
                    return None;
                }
                Some(AgreementKey {
                    alg: *algorithm,
                    public_key: public_key.to_vec(),
                    encoded: encoded.to_owned(),
                })
            })
        })
    }

    pub fn verification_method(&self, id: &Value) -> Option<&str> {
        self.0["verificationMethod"]
            .as_array()?
            .iter()
            .find(|method| &method["id"] == id)
            .and_then(|method| method["publicKeyMultibase"].as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer4 {
    pub long_form: String,
    pub short_form: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedPeer4 {
    pub long_form: String,
    pub short_form: String,
    pub doc: DIDDoc,
}

pub fn is_peer4(value: &str) -> bool {
    value
        .strip_prefix(PREFIX)
        .is_some_and(|rest| rest.starts_with('z'))
}

fn separator(did: &str) -> Option<usize> {
    did[PREFIX.len()..]
        .find(':')
        .map(|index| index + PREFIX.len())
}

pub fn short_form(did: &str) -> Result<String, TokenError> {
    if !is_peer4(did) {
        return Err(TokenError::invalid("Invalid did:peer:4 identifier"));
    }
    Ok(match separator(did) {
        Some(index) => did[..index].to_owned(),
        None => did.to_owned(),
    })
}

pub fn assert_doc_within_max_size(doc: &Value, max_size: usize) -> Result<(), TokenError> {
    let max_entries = max_size.div_ceil(MIN_VERIFICATION_METHOD_BYTES);
    if let Some(methods) = doc.get("verificationMethod").and_then(Value::as_array)
        && methods.len() > max_entries
    {
        return Err(TokenError::invalid(format!(
            "did:peer:4 resolver doc has too many verification methods: {} > {max_entries}",
            methods.len()
        )));
    }
    check_value_depth(doc)?;
    let size = canonical(doc)?.len();
    if size > max_size {
        return Err(TokenError::invalid(format!(
            "did:peer:4 resolver doc too large: {size} > {max_size}"
        )));
    }
    Ok(())
}

pub fn decode(long_form: &str, max_doc_size: Option<usize>) -> Result<DecodedPeer4, TokenError> {
    if !is_peer4(long_form) {
        return Err(TokenError::invalid("Invalid did:peer:4 identifier"));
    }
    let Some(index) = separator(long_form) else {
        return Err(TokenError::invalid(
            "Expected did:peer:4 long form, got short form",
        ));
    };
    let hash_encoded = &long_form[PREFIX.len()..index];
    let encoded_doc = &long_form[index + 1..];

    if js_length(hash_encoded) > MAX_HASH_ENCODED {
        return Err(TokenError::invalid("did:peer:4 hash too large"));
    }
    let max_size = max_doc_size.unwrap_or(DEFAULT_MAX_DOC_SIZE);
    let max_encoded = (((max_size.saturating_add(JSON_MULTICODEC.len()) as f64) * BASE58_EXPANSION)
        .ceil() as usize)
        .saturating_add(8);
    let encoded_length = js_length(encoded_doc);
    if encoded_length > max_encoded {
        return Err(TokenError::invalid(format!(
            "did:peer:4 encoded doc too large: {encoded_length} > {max_encoded}"
        )));
    }

    let hash = multibase::decode(hash_encoded)?;
    if !verify_multihash(&hash, encoded_doc.as_bytes()) {
        return Err(TokenError::invalid("did:peer:4 hash mismatch"));
    }
    let tagged = multibase::decode(encoded_doc)?;
    let Some(doc_bytes) = tagged.strip_prefix(&JSON_MULTICODEC) else {
        return Err(TokenError::invalid(
            "did:peer:4 doc missing JSON multicodec prefix",
        ));
    };
    if doc_bytes.len() > max_size {
        return Err(TokenError::invalid(format!(
            "did:peer:4 doc too large: {} > {max_size}",
            doc_bytes.len()
        )));
    }
    let doc = parse(&to_utf8(doc_bytes.to_vec())?)?;
    let doc = DIDDoc::new(doc)?;
    Ok(DecodedPeer4 {
        long_form: long_form.to_owned(),
        short_form: format!("{PREFIX}{hash_encoded}"),
        doc,
    })
}

pub fn encode(doc: &Value) -> Result<Peer4, TokenError> {
    check_value_depth(doc)?;
    let doc = DIDDoc::new(doc.clone())?;
    let mut tagged = JSON_MULTICODEC.to_vec();
    tagged.extend_from_slice(canonical(doc.as_value())?.as_bytes());
    let encoded_doc = multibase::encode(&tagged)?;
    let hash = multibase::encode(&multihash_sha256(encoded_doc.as_bytes()))?;
    let short_form = format!("{PREFIX}{hash}");
    Ok(Peer4 {
        long_form: format!("{short_form}:{encoded_doc}"),
        short_form,
    })
}

pub fn validate_long_form(long_form: &str) -> Result<(String, DIDDoc), TokenError> {
    let validate = || {
        let decoded = decode(long_form, None)?;
        let encoded = encode(decoded.doc.as_value())?;
        if encoded.long_form != long_form || encoded.short_form != decoded.short_form {
            return Err(TokenError::invalid("Non-canonical did:peer:4 long form"));
        }
        Ok((decoded.short_form, decoded.doc))
    };
    validate().map_err(|error| TokenError::UnresolvableIssuer(error.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn resolves_peer4_with_x_wing_key_agreement() {
        use crate::method::ResolveIssuerHeader;
        use crate::resolve::{ResolveIssuerParams, resolve_issuer};
        let signing = [
            kokuin_crypto::Algorithm::Ed25519.descriptor().multicodec,
            &[1; 32],
        ]
        .concat();
        let public_key = vec![7; 1216];
        let tagged = [
            kokuin_crypto::AgreementAlgorithm::X_WING
                .descriptor()
                .multicodec,
            public_key.as_slice(),
        ]
        .concat();
        let encoded = multibase::encode(&tagged).unwrap();
        let value = json!({
            "verificationMethod": [
                {"id": "#sig", "type": "Multikey", "publicKeyMultibase": multibase::encode(&signing).unwrap()},
                {"id": "#kem", "type": "Multikey", "publicKeyMultibase": encoded}
            ],
            "authentication": ["#sig"],
            "keyAgreement": ["#kem"]
        });
        assert!(canonical(&value).unwrap().len() < DEFAULT_MAX_DOC_SIZE);
        let mut bad = value.clone();
        let oversized = [
            kokuin_crypto::AgreementAlgorithm::X_WING
                .descriptor()
                .multicodec,
            &[1; 80],
        ]
        .concat();
        bad["verificationMethod"].as_array_mut().unwrap().insert(0, json!({
            "id": "#bad", "type": "Multikey", "publicKeyMultibase": multibase::encode(&oversized).unwrap()
        }));
        bad["keyAgreement"] = json!(["#missing", "#bad", "#kem"]);
        assert_eq!(
            DIDDoc::new(bad)
                .unwrap()
                .agreement_key()
                .unwrap()
                .public_key,
            public_key
        );
        let forms = encode(&value).unwrap();
        let resolved = resolve_issuer(
            &forms.long_form,
            &ResolveIssuerHeader::default(),
            &ResolveIssuerParams::default(),
        )
        .unwrap();
        let doc = resolved.peer4_doc.unwrap().1;
        let key = doc.agreement_key().unwrap();
        assert_eq!(key.alg, kokuin_crypto::AgreementAlgorithm::X_WING);
        assert_eq!(key.public_key, public_key);
        assert_eq!(key.encoded, encoded);
    }

    #[test]
    fn validate_long_form_matches_shared_vectors() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../packages/token/test/fixtures/peer4-long-forms.json"
        ))
        .unwrap();
        for vector in vectors.as_array().unwrap() {
            let long_form = vector["longForm"].as_str().unwrap();
            let result = validate_long_form(long_form);
            if vector["valid"].as_bool().unwrap() {
                let (short, doc) = result.unwrap();
                assert_eq!(short, vector["shortForm"].as_str().unwrap());
                assert_eq!(encode(doc.as_value()).unwrap().long_form, long_form);
            } else {
                assert!(
                    matches!(result, Err(TokenError::UnresolvableIssuer(_))),
                    "{}",
                    vector["name"]
                );
            }
        }
    }

    #[test]
    fn resolve_issuer_decodes_long_form_before_methods() {
        use crate::method::{
            DIDMethodResolver, MethodError, ResolveIssuerHeader, ResolvedSigningKey,
        };
        use crate::resolve::{ResolveIssuerParams, resolve_issuer};

        struct PanicMethod;
        impl DIDMethodResolver for PanicMethod {
            fn method(&self) -> &str {
                "peer"
            }
            fn resolve(
                &self,
                _: &str,
                _: &ResolveIssuerHeader,
            ) -> Result<ResolvedSigningKey, MethodError> {
                panic!("long-form resolution must not consult methods")
            }
        }
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../packages/token/test/fixtures/peer4-long-forms.json"
        ))
        .unwrap();
        let vector = &vectors[0];
        let method = PanicMethod;
        let methods: [&dyn DIDMethodResolver; 1] = [&method];
        for historic in [false, true] {
            let resolved = resolve_issuer(
                vector["longForm"].as_str().unwrap(),
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams {
                    methods: &methods,
                    historic,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                resolved.peer4_doc.unwrap().0,
                vector["shortForm"].as_str().unwrap()
            );
            assert_eq!(resolved.public_key.len(), 32);
        }
    }

    #[test]
    fn resolver_none_for_short_form_is_document_missing() {
        use crate::method::ResolveIssuerHeader;
        use crate::resolve::{DIDResolver, ResolveIssuerParams, resolve_issuer};

        struct MissingResolver;
        impl DIDResolver for MissingResolver {
            fn resolve(&self, _: &str) -> Result<Option<Value>, String> {
                Ok(None)
            }
        }
        let short = encode(&doc()).unwrap().short_form;
        let error = resolve_issuer(
            &short,
            &ResolveIssuerHeader::default(),
            &ResolveIssuerParams {
                resolver: Some(&MissingResolver),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(error, TokenError::DocumentMissing(short.clone()));
        assert_eq!(error.name(), "DIDDocumentMissingError");
        assert!(error.is_unresolvable_issuer());
        assert_eq!(error.to_string(), format!("DID document missing: {short}"));
        assert!(matches!(
            resolve_issuer(
                &short,
                &ResolveIssuerHeader::default(),
                &ResolveIssuerParams::default()
            ),
            Err(TokenError::UnresolvableIssuer(_))
        ));
    }

    fn doc() -> Value {
        json!({
            "verificationMethod": [{ "id": "#key-0", "type": "Multikey", "publicKeyMultibase": "z" }],
            "authentication": ["#key-0"],
        })
    }

    #[test]
    fn round_trips_and_forms() {
        let encoded = encode(&doc()).unwrap();
        let decoded = decode(&encoded.long_form, None).unwrap();
        assert_eq!(decoded.short_form, encoded.short_form);
        assert_eq!(decoded.doc.as_value(), &doc());
        assert_eq!(short_form(&encoded.long_form).unwrap(), encoded.short_form);
        assert_eq!(short_form(&encoded.short_form).unwrap(), encoded.short_form);
        assert!(!is_peer4("did:peer:4"));
        assert!(!is_peer4("did:peer:2z"));
        assert_eq!(
            short_form("did:key:z").unwrap_err().to_string(),
            "Invalid did:peer:4 identifier"
        );
    }

    #[test]
    fn rejects_bad_segments() {
        let encoded = encode(&doc()).unwrap();
        let error = |did: &str| decode(did, None).unwrap_err().to_string();
        let long_hash = format!("did:peer:4z{}:zabc", "2".repeat(64));
        assert_eq!(error(&long_hash), "did:peer:4 hash too large");
        let untagged = multibase::encode(b"{}").unwrap();
        let hash = multibase::encode(&multihash_sha256(untagged.as_bytes())).unwrap();
        assert_eq!(
            error(&format!("did:peer:4{hash}:{untagged}")),
            "did:peer:4 doc missing JSON multicodec prefix"
        );
        let mut tagged = JSON_MULTICODEC.to_vec();
        tagged.extend_from_slice(b"{}");
        let bad = multibase::encode(&tagged).unwrap();
        let hash = multibase::encode(&multihash_sha256(bad.as_bytes())).unwrap();
        assert_eq!(
            error(&format!("did:peer:4{hash}:{bad}")),
            "did:peer:4 doc failed schema validation"
        );
        assert!(decode(&encoded.long_form, Some(0)).is_err());
    }

    fn base58_unbounded(bytes: &[u8]) -> String {
        let alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
        let mut digits: Vec<u32> = Vec::new();
        for &byte in &bytes[zeros..] {
            let mut carry = u32::from(byte);
            for digit in digits.iter_mut() {
                carry += *digit << 8;
                *digit = carry % 58;
                carry /= 58;
            }
            while carry > 0 {
                digits.push(carry % 58);
                carry /= 58;
            }
        }
        let mut out = "1".repeat(zeros);
        out.extend(
            digits
                .iter()
                .rev()
                .map(|&d| char::from(alphabet[d as usize])),
        );
        out
    }

    #[test]
    fn deep_embedded_doc_is_refused_on_a_small_stack() {
        let depth = 1450;
        let json = format!(
            r##"{{"verificationMethod":[{{"id":"#k","type":"Multikey","publicKeyMultibase":"z"}}],"x":{}{}}}"##,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let mut tagged = JSON_MULTICODEC.to_vec();
        tagged.extend_from_slice(json.as_bytes());
        let encoded_doc = format!("z{}", base58_unbounded(&tagged));
        assert!(encoded_doc.len() <= 4097, "fits the decode limit");
        let hash = multibase::encode(&multihash_sha256(encoded_doc.as_bytes())).unwrap();
        let long_form = format!("did:peer:4{hash}:{encoded_doc}");
        let result = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || decode(&long_form, None).map(|_| ()))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(
            result,
            Err(TokenError::invalid(
                "JSON exceeds maximum nesting depth of 128"
            ))
        );
    }

    #[test]
    fn round_trips_maximum_size_documents() {
        for size in [DEFAULT_MAX_DOC_SIZE - 1, DEFAULT_MAX_DOC_SIZE] {
            let mut large = doc();
            large["label"] = json!("");
            large["label"] = json!("x".repeat(size - canonical(&large).unwrap().len()));
            assert_eq!(canonical(&large).unwrap().len(), size);
            assert_doc_within_max_size(&large, DEFAULT_MAX_DOC_SIZE).unwrap();
            let encoded = encode(&large).unwrap();
            let (short, decoded) = validate_long_form(&encoded.long_form).unwrap();
            assert_eq!(short, encoded.short_form);
            assert_eq!(decoded.as_value(), &large);
        }
    }

    #[test]
    fn encode_refuses_what_base58_cannot_hold() {
        let mut big = doc();
        big["label"] = json!("");
        big["label"] = json!("x".repeat(DEFAULT_MAX_DOC_SIZE + 1 - canonical(&big).unwrap().len()));
        assert_eq!(canonical(&big).unwrap().len(), DEFAULT_MAX_DOC_SIZE + 1);
        assert_eq!(encode(&big), Err(TokenError::invalid("invalid length")));
    }

    #[test]
    fn size_guard_counts_entries_first() {
        let methods: Vec<Value> = (0..104)
            .map(|_| json!({ "id": "#k", "type": "Multikey", "publicKeyMultibase": "z" }))
            .collect();
        let crowded = json!({ "verificationMethod": methods });
        assert_eq!(
            assert_doc_within_max_size(&crowded, DEFAULT_MAX_DOC_SIZE)
                .unwrap_err()
                .to_string(),
            "did:peer:4 resolver doc has too many verification methods: 104 > 103"
        );
        assert!(assert_doc_within_max_size(&doc(), DEFAULT_MAX_DOC_SIZE).is_ok());
    }
}
