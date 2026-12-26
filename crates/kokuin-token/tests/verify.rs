use ed25519_dalek::SigningKey;
use kokuin_token::{
    DIDCache, DIDMethodResolver, InMemoryDIDCache, MethodError, ResolveIssuerHeader,
    ResolvedSigningKey, SignError, SignatureAlgorithm, TokenError, TokenSigner, VerifyOptions,
    did_key, peer4, sign_token, stringify_token, verify_token,
};
use serde_json::{Map, Value, json};
use sozai_codec::base64url;

struct Signer {
    id: String,
    seed: [u8; 32],
    kid: Option<String>,
}

fn public_key(seed: [u8; 32]) -> Vec<u8> {
    SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
        .to_vec()
}

impl Signer {
    fn did_key(seed: [u8; 32]) -> Self {
        Self {
            id: did_key::encode(SignatureAlgorithm::Ed25519, &public_key(seed)).unwrap(),
            seed,
            kid: None,
        }
    }

    fn with_id(seed: [u8; 32], id: &str) -> Self {
        Self {
            id: id.to_owned(),
            seed,
            kid: None,
        }
    }
}

impl TokenSigner for Signer {
    fn id(&self) -> &str {
        &self.id
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }
    fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        kokuin_crypto::sign_ed25519(&self.seed, message)
            .map(Vec::from)
            .map_err(|error| SignError(format!("{error:?}")))
    }
}

fn token(signer: &Signer, payload: Value) -> String {
    let payload = payload.as_object().cloned().unwrap_or_default();
    stringify_token(&sign_token(signer, Map::new(), payload).unwrap()).unwrap()
}

fn error(token: &str, options: &VerifyOptions<'_>) -> TokenError {
    verify_token(token, kokuin_token::KeyPurpose::Write, options).unwrap_err()
}

struct FixedMethod {
    current: Vec<u8>,
    historic: Option<Vec<u8>>,
    failure: Option<MethodError>,
}

impl DIDMethodResolver for FixedMethod {
    fn method(&self) -> &str {
        "test"
    }

    fn resolve(
        &self,
        _did: &str,
        _header: &ResolveIssuerHeader,
    ) -> Result<ResolvedSigningKey, MethodError> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        Ok(ResolvedSigningKey {
            alg: SignatureAlgorithm::Ed25519,
            public_key: self.current.clone(),
        })
    }

    fn resolve_historic(
        &self,
        _did: &str,
        _header: &ResolveIssuerHeader,
    ) -> Option<Result<ResolvedSigningKey, MethodError>> {
        self.historic.clone().map(|public_key| {
            Ok(ResolvedSigningKey {
                alg: SignatureAlgorithm::Ed25519,
                public_key,
            })
        })
    }
}

#[test]
fn injected_method_current_and_historic_keys() {
    let (old, new) = ([7; 32], [8; 32]);
    let method = FixedMethod {
        current: public_key(new),
        historic: Some(public_key(old)),
        failure: None,
    };
    let methods: [&dyn DIDMethodResolver; 1] = [&method];
    let signed_by_old = token(&Signer::with_id(old, "did:test:a"), json!({}));
    let current = VerifyOptions {
        methods: &methods,
        ..VerifyOptions::default()
    };
    assert_eq!(
        error(&signed_by_old, &current),
        TokenError::InvalidSignature
    );
    let historic = VerifyOptions {
        historic: true,
        ..current
    };
    assert_eq!(
        verify_token(&signed_by_old, kokuin_token::KeyPurpose::Write, &historic)
            .unwrap()
            .public_key,
        public_key(old)
    );

    let current_only = FixedMethod {
        current: public_key(old),
        historic: None,
        failure: None,
    };
    let methods: [&dyn DIDMethodResolver; 1] = [&current_only];
    let options = VerifyOptions {
        methods: &methods,
        historic: true,
        ..VerifyOptions::default()
    };
    let refused = error(&signed_by_old, &options);
    assert_eq!(refused.name(), "UnresolvableIssuerError");
    assert_eq!(
        refused.to_string(),
        "DID method test cannot resolve historic keys: did:test:a"
    );
    assert_eq!(
        error(&signed_by_old, &VerifyOptions::default()),
        TokenError::UnresolvableIssuer("Unknown DID: did:test:a".into())
    );
}

#[test]
fn injected_method_errors_keep_their_category() {
    let signed = token(&Signer::with_id([7; 32], "did:test:a"), json!({}));
    for (failure, name, reason) in [
        (
            MethodError::IssuerKeyNotFound("no such key".into()),
            "IssuerKeyNotFoundError",
            kokuin_token::error_registry::ISSUER_KEY_NOT_FOUND,
        ),
        (
            MethodError::Unresolvable("log unavailable".into()),
            "UnresolvableIssuerError",
            kokuin_token::error_registry::ISSUER_RESOLUTION_FAILED,
        ),
    ] {
        let method = FixedMethod {
            current: Vec::new(),
            historic: None,
            failure: Some(failure),
        };
        let methods: [&dyn DIDMethodResolver; 1] = [&method];
        let options = VerifyOptions {
            methods: &methods,
            ..VerifyOptions::default()
        };
        let failure = error(&signed, &options);
        assert_eq!(failure.name(), name);
        assert_eq!(failure.reason(), Some(reason));
        assert_eq!(
            failure.is_unresolvable_issuer(),
            matches!(failure, TokenError::ResolutionFailed(_))
        );
    }
}

fn peer4_identity(seed: [u8; 32]) -> (Value, peer4::Peer4) {
    let mut key = vec![0xed, 0x01];
    key.extend(public_key(seed));
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/multi-key-documents.json"
    ))
    .unwrap();
    let mut doc = fixtures[0]["doc"].clone();
    doc["verificationMethod"][0]["publicKeyMultibase"] =
        json!(kokuin_token::multibase::encode(&key).unwrap());
    let forms = peer4::encode(&doc).unwrap();
    (doc, forms)
}

#[test]
fn cache_learns_long_form_documents_only_after_verification() {
    let seed = [9; 32];
    let (doc, forms) = peer4_identity(seed);
    let cache = InMemoryDIDCache::default();
    let options = VerifyOptions {
        cache: Some(&cache),
        ..VerifyOptions::default()
    };
    let forged = token(&Signer::with_id([1; 32], &forms.long_form), json!({}));
    assert_eq!(error(&forged, &options), TokenError::InvalidSignature);
    assert!(cache.get(&forms.short_form).is_none());

    let long = token(&Signer::with_id(seed, &forms.long_form), json!({}));
    verify_token(&long, kokuin_token::KeyPurpose::Write, &options).unwrap();
    assert_eq!(cache.get(&forms.short_form), Some(doc));
    let short = token(&Signer::with_id(seed, &forms.short_form), json!({}));
    assert_eq!(
        verify_token(&short, kokuin_token::KeyPurpose::Write, &options)
            .unwrap()
            .public_key,
        public_key(seed)
    );
}

#[test]
fn time_and_audience_claims() {
    let signer = Signer::did_key([3; 32]);
    let signed = token(
        &signer,
        json!({ "exp": 100, "nbf": 50, "aud": "did:example:a" }),
    );
    let at = |time: f64| VerifyOptions {
        at_time: Some(time),
        ..VerifyOptions::default()
    };
    assert!(verify_token(&signed, kokuin_token::KeyPurpose::Write, &at(75.0)).is_ok());
    assert_eq!(error(&signed, &at(101.0)).to_string(), "Token expired");
    assert_eq!(error(&signed, &at(49.0)).to_string(), "Token not yet valid");
    let tolerant = VerifyOptions {
        clock_tolerance: 2.0,
        ..at(101.0)
    };
    assert!(verify_token(&signed, kokuin_token::KeyPurpose::Write, &tolerant).is_ok());

    let other: [&str; 1] = ["did:example:b"];
    let options = VerifyOptions {
        audience: Some(&other),
        ..at(75.0)
    };
    assert_eq!(
        error(&signed, &options).reason(),
        Some(kokuin_token::error_registry::INVALID_TOKEN)
    );
    assert_eq!(
        error(&signed, &options).to_string(),
        "Invalid token: audience \"did:example:a\" not accepted"
    );
    let unaddressed = token(&signer, json!({}));
    assert_eq!(
        error(&unaddressed, &options).reason(),
        Some(kokuin_token::error_registry::INVALID_TOKEN)
    );
    assert_eq!(
        error(&unaddressed, &options).to_string(),
        "Invalid token: audience missing not accepted"
    );
}

fn segment(value: Value) -> String {
    base64url::encode(value.to_string().as_bytes())
}

#[test]
fn header_and_format_rejections() {
    let message = |token: &str| error(token, &VerifyOptions::default()).to_string();
    let payload = segment(json!({ "iss": "did:key:z" }));
    assert_eq!(
        message("a.b"),
        "Invalid token format: expected 3 parts separated by dots"
    );
    assert_eq!(
        message(&format!(
            "{}.{payload}.",
            segment(json!({ "alg": "EdDSA" }))
        )),
        "Invalid token header type"
    );
    assert_eq!(
        message(&format!(
            "{}.{payload}.",
            segment(json!({ "typ": "JWT", "alg": "none" }))
        )),
        "Invalid token: unsigned tokens rejected, pass allowUnsigned to accept"
    );
    assert_eq!(
        message(&format!(
            "{}.{payload}.",
            segment(json!({ "typ": "JWT", "alg": "HS256" }))
        )),
        "Unsupported signature algorithm"
    );
    assert_eq!(message("!!.x.y"), "Invalid base64url encoding");
    let invalid_utf8 = base64url::encode(&[0xff]);
    assert_eq!(
        error(&format!("{invalid_utf8}.x.y"), &VerifyOptions::default()).name(),
        "TypeError"
    );
    let signer = Signer::did_key([4; 32]);
    let mismatched = sign_token(
        &signer,
        Map::new(),
        json!({ "iss": "did:key:other" })
            .as_object()
            .cloned()
            .unwrap(),
    );
    assert_eq!(
        mismatched.unwrap_err().to_string(),
        "Invalid payload: issuer does not match signer"
    );
}

#[test]
fn header_kid_is_text_for_an_injected_method() {
    let seed = [7; 32];
    let signer = Signer::with_id(seed, "did:test:a");
    let method = FixedMethod {
        current: public_key(seed),
        historic: None,
        failure: None,
    };
    let methods: [&dyn DIDMethodResolver; 1] = [&method];
    let options = VerifyOptions {
        methods: &methods,
        ..VerifyOptions::default()
    };
    let with_kid = |kid: Value| {
        let header = Map::from_iter([("kid".to_owned(), kid)]);
        stringify_token(&sign_token(&signer, header, Map::new()).unwrap()).unwrap()
    };
    verify_token(
        &with_kid(json!("#key-0")),
        kokuin_token::KeyPurpose::Write,
        &options,
    )
    .unwrap();
    for kid in [json!(7), Value::Null, json!(["#key-0"])] {
        let refused = verify_token(
            &with_kid(kid.clone()),
            kokuin_token::KeyPurpose::Write,
            &options,
        );
        let refused = refused.expect_err(&format!("kid {kid}"));
        assert_eq!(
            refused.reason(),
            Some(kokuin_token::error_registry::INVALID_TOKEN)
        );
        assert_eq!(refused.to_string(), "Invalid token: malformed header");
    }
}

struct LyingCache(Value);

impl DIDCache for LyingCache {
    fn get(&self, _short_form: &str) -> Option<Value> {
        Some(self.0.clone())
    }

    fn set(&self, _short_form: &str, _doc: &Value) -> Result<(), TokenError> {
        Ok(())
    }
}

#[test]
fn cache_answer_is_checked_against_the_short_form() {
    let (_, forms) = peer4_identity([9; 32]);
    let attacker = [10; 32];
    let (attacker_doc, _) = peer4_identity(attacker);
    let cache = LyingCache(attacker_doc);
    let options = VerifyOptions {
        cache: Some(&cache),
        ..VerifyOptions::default()
    };
    let forged = token(&Signer::with_id(attacker, &forms.short_form), json!({}));
    assert_eq!(
        error(&forged, &options),
        TokenError::UnresolvableIssuer("DIDResolver: short form/doc hash mismatch".into())
    );
}

#[test]
fn non_object_segments_are_errors() {
    let payload = segment(json!({ "iss": "did:key:z" }));
    let null_header = error(
        &format!("{}.{payload}.", segment(Value::Null)),
        &VerifyOptions::default(),
    );
    assert_eq!(null_header.name(), "TypeError");
    assert_eq!(
        null_header.to_string(),
        "Cannot read properties of null (reading 'typ')"
    );
    assert_eq!(
        error(
            &format!("{}.{payload}.", segment(json!([]))),
            &VerifyOptions::default()
        )
        .to_string(),
        "Invalid token header type"
    );
    let header = segment(json!({ "typ": "JWT", "alg": "EdDSA" }));
    let array_payload = error(
        &format!("{header}.{}.AA", segment(json!([1]))),
        &VerifyOptions::default(),
    );
    assert_eq!(array_payload.name(), "AggregateError");
    assert_eq!(
        array_payload.to_string(),
        "Validation failed for schema object (/ type)"
    );
    for token in [
        format!("{}.{payload}.AA", segment(json!("text"))),
        format!("{header}.{}.AA", segment(Value::Null)),
    ] {
        assert!(
            kokuin_token::decode_signed_token(&token).is_err(),
            "{token}"
        );
    }
    let decoded = kokuin_token::decode_signed_token(&format!("{header}.{payload}.AA")).unwrap();
    assert_eq!(decoded.payload["iss"], json!("did:key:z"));
}

struct DeepResolver(usize);

impl kokuin_token::DIDResolver for DeepResolver {
    fn resolve(&self, _did: &str) -> Result<Option<Value>, String> {
        let mut deep = Value::Array(Vec::new());
        for _ in 0..self.0 {
            deep = Value::Array(vec![deep]);
        }
        let mut doc = json!({
            "verificationMethod": [{ "id": "#key-0", "type": "Multikey", "publicKeyMultibase": "z" }],
            "authentication": ["#key-0"],
        });
        doc["x"] = deep;
        Ok(Some(doc))
    }
}

#[test]
fn deep_resolver_document_is_unresolvable_on_a_small_stack() {
    let seed = [9; 32];
    let (_, forms) = peer4_identity(seed);
    let signed = token(&Signer::with_id(seed, &forms.short_form), json!({}));
    let result = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            let resolver = DeepResolver(200_000);
            let options = VerifyOptions {
                resolver: Some(&resolver),
                ..VerifyOptions::default()
            };
            verify_token(&signed, kokuin_token::KeyPurpose::Write, &options).map(|_| ())
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        result,
        Err(TokenError::ResolutionFailed(
            "JSON exceeds maximum nesting depth of 128".into()
        ))
    );
    let cache = InMemoryDIDCache::default();
    let shallow = kokuin_token::DIDResolver::resolve(&DeepResolver(200), "")
        .unwrap()
        .unwrap();
    assert_eq!(
        cache
            .set(&forms.short_form, &shallow)
            .unwrap_err()
            .to_string(),
        "JSON exceeds maximum nesting depth of 128"
    );
}

#[test]
fn null_peer_document_is_missing() {
    struct NullDocument;
    impl kokuin_token::DIDResolver for NullDocument {
        fn resolve(&self, _: &str) -> Result<Option<Value>, String> {
            Ok(Some(Value::Null))
        }
    }
    let seed = [9; 32];
    let (_, forms) = peer4_identity(seed);
    let signed = token(&Signer::with_id(seed, &forms.short_form), json!({}));
    let options = VerifyOptions {
        resolver: Some(&NullDocument),
        ..VerifyOptions::default()
    };
    assert_eq!(
        error(&signed, &options),
        TokenError::DocumentMissing(forms.short_form)
    );
}
