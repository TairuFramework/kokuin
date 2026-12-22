use kokuin_token::{
    MethodError, OrderedSet, TokenError, document_denied, find_method_resolver, peer4,
};
use serde_json::Value;

use crate::{CapabilityError, ChainOptions};

pub const AUDIENCE_REVOKED: &str = "Invalid capability: audience is revoked by the subject";

pub const DENY_SET_UNAVAILABLE: &str =
    "Invalid capability: no resolver for the subject, so its deny set cannot be checked";

fn carries_own_keys(did: &str) -> bool {
    kokuin_token::is_key_did(did) || kokuin_token::is_peer_did(did)
}

pub(crate) fn method_error(
    (error, reason): (MethodError, Option<kokuin_token::ErrorReason>),
) -> CapabilityError {
    match error {
        MethodError::IssuerKeyNotFound(message) => TokenError::IssuerKeyNotFound(message).into(),
        MethodError::Unresolvable(message) => match reason {
            Some(reason) => CapabilityError::refused(reason, message),
            None => CapabilityError::Invalid(message),
        },
    }
}

pub(crate) fn assert_audience_not_revoked(
    payload: &Value,
    options: &ChainOptions<'_>,
) -> Result<(), CapabilityError> {
    let (Some(sub), Some(aud)) = (payload["sub"].as_str(), payload["aud"].as_str()) else {
        return Ok(());
    };
    let Some(resolver) = find_method_resolver(options.methods, sub) else {
        if carries_own_keys(sub) {
            return Ok(());
        }
        return Err(CapabilityError::refused(
            crate::error_registry::DENY_SET_UNAVAILABLE,
            format!("{DENY_SET_UNAVAILABLE}: {sub}"),
        ));
    };
    let Some(denied) = resolver.resolve_deny_set_with_reason(sub) else {
        return Ok(());
    };
    let denied: OrderedSet = denied.map_err(method_error)?.into_iter().collect();
    let mut document_did = aud.to_owned();
    if peer4::is_peer4_did(aud) && denied.iter().any(|entry| entry.starts_with('#')) {
        let short_form = peer4::short_form(aud)?;
        if aud == short_form {
            let doc = match options.cache.and_then(|cache| cache.get(&short_form)) {
                Some(doc) => Some(doc),
                None => match options.resolver {
                    Some(resolver) => resolver
                        .resolve(&short_form)
                        .map_err(CapabilityError::invalid)?,
                    None => None,
                },
            }
            .ok_or_else(|| TokenError::DocumentMissing(short_form.clone()))?;
            kokuin_token::document::validate_multi_key_document(&doc)?;
            let encoded = peer4::encode(&doc)?;
            if encoded.short_form != short_form {
                return Err(CapabilityError::invalid(
                    "DIDResolver: short form/doc hash mismatch",
                ));
            }
            document_did = encoded.long_form;
            if let Some(cache) = options.cache {
                cache.set(&short_form, &doc)?;
            }
        } else {
            let (_, doc) = peer4::validate_long_form(aud)?;
            if let Some(cache) = options.cache {
                cache.set(&short_form, doc.as_value())?;
            }
        }
    }
    if document_denied(&denied, &document_did) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            format!("{AUDIENCE_REVOKED}: {aud}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChainOptions, check_delegation_chain};
    use kokuin_controller::ControllerResolver;
    use kokuin_token::{
        DIDCache, DIDMethodResolver, DIDResolver, InMemoryDIDCache, ResolveIssuerHeader,
        ResolvedSigningKey, peer4,
    };
    use std::cell::Cell;
    use std::collections::BTreeSet;

    struct Subject(BTreeSet<String>);
    impl DIDMethodResolver for Subject {
        fn method(&self) -> &str {
            "kokuin"
        }
        fn resolve(
            &self,
            _: &str,
            _: &ResolveIssuerHeader,
        ) -> Result<ResolvedSigningKey, MethodError> {
            unreachable!()
        }
        fn resolve_deny_set(&self, _: &str) -> Option<Result<BTreeSet<String>, MethodError>> {
            Some(Ok(self.0.clone()))
        }
    }
    struct Document {
        doc: Option<Value>,
        error: bool,
        calls: Cell<usize>,
    }
    impl DIDResolver for Document {
        fn resolve(&self, _: &str) -> Result<Option<Value>, String> {
            self.calls.set(self.calls.get() + 1);
            if self.error {
                Err("resolver failed".into())
            } else {
                Ok(self.doc.clone())
            }
        }
    }
    struct UncheckedCache(Option<Value>);
    impl DIDCache for UncheckedCache {
        fn get(&self, _: &str) -> Option<Value> {
            self.0.clone()
        }
        fn set(&self, _: &str, _: &Value) -> Result<(), TokenError> {
            panic!("Unexpected cache write")
        }
    }
    fn fixtures() -> (Value, Value) {
        (
            serde_json::from_str(include_str!(
                "../../../packages/token/test/fixtures/document-denials.json"
            ))
            .unwrap(),
            serde_json::from_str(include_str!(
                "../../../packages/token/test/fixtures/short-form-denials.json"
            ))
            .unwrap(),
        )
    }
    fn check(sub: &str, aud: &str, options: &ChainOptions<'_>) -> Result<(), CapabilityError> {
        check_delegation_chain(
            &serde_json::json!({"iss":sub,"sub":sub,"aud":aud}),
            &[],
            options,
        )
    }
    #[test]
    fn short_audiences_use_snapshot_and_rev_denials_in_every_context() {
        let (documents, cases) = fixtures();
        let doc = &documents["doc"];
        let peer = peer4::encode(doc).unwrap();
        for item in cases["logs"].as_array().unwrap() {
            for context in cases["contexts"].as_array().unwrap() {
                let log = item["log"].clone();
                let subject = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
                let cache = InMemoryDIDCache::default();
                if context == "populated" {
                    cache.set(&peer.short_form, doc).unwrap();
                }
                let resolver = Document {
                    doc: Some(doc.clone()),
                    error: false,
                    calls: Cell::new(0),
                };
                let methods: [&dyn DIDMethodResolver; 1] = [&subject];
                let mut options = ChainOptions::new(0.0);
                options.methods = &methods;
                options.cache = Some(&cache);
                if context == "cold" {
                    options.resolver = Some(&resolver);
                }
                let sub = item["did"].as_str().unwrap();
                if context == "long-then-short" {
                    assert!(
                        check(sub, &peer.long_form, &options)
                            .unwrap_err()
                            .to_string()
                            .contains(AUDIENCE_REVOKED)
                    );
                }
                assert!(
                    check(sub, &peer.short_form, &options)
                        .unwrap_err()
                        .to_string()
                        .contains(AUDIENCE_REVOKED),
                    "{} {} {context}",
                    item["name"],
                    item["source"]
                );
                assert_eq!(
                    resolver.calls.get(),
                    usize::from(
                        context == "cold" && item["target"].as_str().unwrap().starts_with('#')
                    )
                );
                let control = Subject(["#unrelated".to_owned()].into_iter().collect());
                let controls: [&dyn DIDMethodResolver; 1] = [&control];
                options.methods = &controls;
                let control_cache = InMemoryDIDCache::default();
                options.cache = Some(&control_cache);
                if context == "populated" {
                    control_cache.set(&peer.short_form, doc).unwrap();
                }
                if context == "long-then-short" {
                    check(sub, &peer.long_form, &options).unwrap();
                }
                assert!(check(sub, &peer.short_form, &options).is_ok());
            }
        }
    }
    #[test]
    fn missing_mismatched_and_invalid_documents_are_observable() {
        let (documents, cases) = fixtures();
        let peer = peer4::encode(&documents["doc"]).unwrap();
        for refusal in cases["refusals"].as_array().unwrap() {
            let refusal = refusal.as_str().unwrap();
            let mut doc = documents["doc"].clone();
            let invalid = refusal.ends_with("invalid");
            if invalid {
                doc["assertionMethod"] = serde_json::json!([]);
            } else {
                doc["extra"] = Value::Bool(true);
            }
            let aud = if invalid {
                peer4::encode(&doc).unwrap().short_form
            } else {
                peer.short_form.clone()
            };
            let cache = UncheckedCache((refusal != "cache-missing").then_some(doc.clone()));
            let resolver = Document {
                doc: (refusal != "missing").then_some(doc),
                error: refusal == "resolver-error",
                calls: Cell::new(0),
            };
            let subject = Subject(["#unrelated".to_owned()].into_iter().collect());
            let methods: [&dyn DIDMethodResolver; 1] = [&subject];
            let mut options = ChainOptions::new(0.0);
            options.methods = &methods;
            if !["no-context", "cache-missing"].contains(&refusal) {
                options.resolver = Some(&resolver);
            }
            if refusal.starts_with("cache-") {
                options.cache = Some(&cache);
            }
            let error = check("did:kokuin:subject", &aud, &options)
                .unwrap_err()
                .to_string();
            let expected = if invalid {
                "assertionMethod"
            } else if ["missing", "no-context", "cache-missing"].contains(&refusal) {
                "document missing"
            } else if refusal == "resolver-error" {
                "resolver failed"
            } else {
                "hash mismatch"
            };
            assert!(error.contains(expected), "{refusal}: {error}");
        }
    }
    #[test]
    fn did_only_denials_do_not_resolve_short_audiences() {
        let (documents, _) = fixtures();
        let peer = peer4::encode(&documents["doc"]).unwrap();
        let resolver = Document {
            doc: None,
            error: true,
            calls: Cell::new(0),
        };
        for (target, denied) in [
            ("did:kokuin:other", false),
            (peer.short_form.as_str(), true),
        ] {
            let subject = Subject([target.to_owned()].into_iter().collect());
            let methods: [&dyn DIDMethodResolver; 1] = [&subject];
            let mut options = ChainOptions::new(0.0);
            options.methods = &methods;
            options.resolver = Some(&resolver);
            assert_eq!(
                check("did:kokuin:subject", &peer.short_form, &options).is_err(),
                denied
            );
        }
        assert_eq!(resolver.calls.get(), 0);
    }
}
