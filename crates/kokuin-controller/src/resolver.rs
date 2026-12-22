use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;

use kokuin_token::{
    DIDMethodResolver, KeyAlgorithm, MemberQuery, MethodError, ResolveIssuerHeader,
    ResolvedAgreementKey, ResolvedHistoricMember, ResolvedMember, ResolvedSigningKey,
};
use serde_json::Value;

use crate::ControllerError;
use crate::canonical::{dismantle, within_input_depth};
use crate::epoch::EpochLimits;

use crate::history::{LogStore, authoritative_log};
use crate::js::prop;
use crate::keys::decode_key;
use crate::log::MALFORMED_LOG;
use crate::state_resolver::{
    DID_METHOD, EPOCH_SATURATED, FoldedView, agreement_keys_from, deny_set_from,
    historic_member_from, member_from, signing_key_from_using,
};

const CONTEXT: &str = "Controller resolver";

pub type LoadLog = Box<dyn Fn(&str) -> Result<Option<Value>, String>>;

pub struct ControllerResolver {
    load_log: LoadLog,
    history: Option<Arc<dyn LogStore>>,
    limits: EpochLimits,
}

impl ControllerResolver {
    pub fn new(load_log: LoadLog) -> Self {
        Self {
            load_log,
            history: None,
            limits: EpochLimits::default(),
        }
    }

    pub fn with_history(mut self, history: Arc<dyn LogStore>) -> Self {
        self.history = Some(history);
        self
    }

    pub fn with_limits(mut self, limits: EpochLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn frozen(&self) -> FrozenResolver<'_> {
        FrozenResolver {
            parent: self,
            views: RefCell::new(HashMap::new()),
        }
    }

    fn compute_view(&self, did: &str) -> Result<FoldedView, ControllerError> {
        let unknown = || {
            ControllerError::refused(
                crate::error_registry::CONTROLLER_UNKNOWN,
                format!("Unknown DID: {did}"),
            )
        };
        if !kokuin_token::is_controller_did(did) {
            return Err(unknown());
        }
        let log = match (self.load_log)(did).map_err(ControllerError::plain)? {
            None | Some(Value::Null) => return Err(unknown()),
            Some(log) => Dismantled(log),
        };
        let log = &log.0;
        if prop(log, "events").is_some_and(Value::is_array)
            && prop(log, "chain")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            && crate::log::has_only_log_fields(log)
        {
            return Err(unknown());
        }
        if !within_input_depth(log) {
            return Err(ControllerError::plain(format!(
                "{CONTEXT}: invalid log for {did}: {MALFORMED_LOG} at event 0"
            )));
        }
        let Some(history) = &self.history else {
            let settled = authoritative_log(did, log, None, CONTEXT, self.limits)?;
            return Ok(FoldedView {
                states: settled.result.states,
                head: settled.result.head,
            });
        };
        let mut view = None;
        history.merge(did, &mut |seen| {
            let settled = authoritative_log(did, log, seen, CONTEXT, self.limits)?;
            view = Some(FoldedView {
                states: settled.result.states,
                head: settled.result.head,
            });
            Ok(settled.log)
        })?;
        view.ok_or_else(|| {
            ControllerError::plain(format!(
                "{CONTEXT}: the log store did not run the merge for {did}"
            ))
        })
    }
}

struct Dismantled(Value);

impl Drop for Dismantled {
    fn drop(&mut self) {
        dismantle(std::mem::take(&mut self.0));
    }
}

pub struct FrozenResolver<'a> {
    parent: &'a ControllerResolver,
    views: RefCell<HashMap<String, Rc<ResolverView>>>,
}

struct ResolverView {
    folded: FoldedView,
    signing_keys: RefCell<HashMap<String, (KeyAlgorithm, Vec<u8>)>>,
}

impl ResolverView {
    fn new(folded: FoldedView) -> Self {
        Self {
            folded,
            signing_keys: RefCell::new(HashMap::new()),
        }
    }

    fn decode_signing_key(&self, encoded: &str) -> Result<(KeyAlgorithm, Vec<u8>), String> {
        if let Some(key) = self.signing_keys.borrow().get(encoded) {
            return Ok(key.clone());
        }
        let key = decode_key(encoded)?;
        self.signing_keys
            .borrow_mut()
            .insert(encoded.to_owned(), key.clone());
        Ok(key)
    }
}

trait Views {
    fn view(&self, did: &str) -> Result<Rc<ResolverView>, ControllerError>;

    fn live(&self, did: &str) -> Result<Rc<ResolverView>, ControllerError> {
        let view = self.view(did)?;
        if view.folded.head.saturated {
            return Err(ControllerError::plain(format!("{EPOCH_SATURATED}: {did}")));
        }
        Ok(view)
    }
}

impl Views for ControllerResolver {
    fn view(&self, did: &str) -> Result<Rc<ResolverView>, ControllerError> {
        self.compute_view(did).map(ResolverView::new).map(Rc::new)
    }
}

impl Views for FrozenResolver<'_> {
    fn view(&self, did: &str) -> Result<Rc<ResolverView>, ControllerError> {
        if let Some(view) = self.views.borrow().get(did) {
            return Ok(Rc::clone(view));
        }
        let view = Rc::new(ResolverView::new(self.parent.compute_view(did)?));
        self.views
            .borrow_mut()
            .insert(did.to_owned(), Rc::clone(&view));
        Ok(view)
    }
}

macro_rules! answers {
    ($type:ty) => {
        impl $type {
            pub fn list_members(
                &self,
                did: &str,
                at: f64,
            ) -> Result<Vec<crate::state_resolver::EffectiveMember>, ControllerError> {
                Ok(crate::state_resolver::list_members(
                    &self.live(did)?.folded.head,
                    at,
                ))
            }

            pub fn signing_key(
                &self,
                did: &str,
                header: &ResolveIssuerHeader,
                historic: bool,
            ) -> Result<ResolvedSigningKey, ControllerError> {
                let view = self.live(did)?;
                signing_key_from_using(did, &view.folded, header, historic, |encoded| {
                    view.decode_signing_key(encoded)
                })
            }

            pub fn deny_set(&self, did: &str) -> Result<BTreeSet<String>, ControllerError> {
                Ok(deny_set_from(&self.live(did)?.folded.head))
            }

            pub fn agreement_keys(
                &self,
                did: &str,
            ) -> Result<Vec<ResolvedAgreementKey>, ControllerError> {
                agreement_keys_from(did, &self.live(did)?.folded.head)
            }

            pub fn member(
                &self,
                subject: &str,
                query: &MemberQuery,
            ) -> Result<ResolvedMember, ControllerError> {
                member_from(subject, &self.live(subject)?.folded.head, query)
            }

            pub fn member_historic(
                &self,
                subject: &str,
                query: &MemberQuery,
            ) -> Result<ResolvedHistoricMember, ControllerError> {
                historic_member_from(subject, &self.live(subject)?.folded, query)
            }
        }

        impl DIDMethodResolver for $type {
            fn method(&self) -> &str {
                DID_METHOD
            }

            fn resolve(
                &self,
                did: &str,
                header: &ResolveIssuerHeader,
            ) -> Result<ResolvedSigningKey, MethodError> {
                self.signing_key(did, header, false)
                    .map_err(MethodError::from)
            }

            fn resolve_historic(
                &self,
                did: &str,
                header: &ResolveIssuerHeader,
            ) -> Option<Result<ResolvedSigningKey, MethodError>> {
                Some(
                    self.signing_key(did, header, true)
                        .map_err(MethodError::from),
                )
            }

            fn resolve_agreement_key(
                &self,
                did: &str,
            ) -> Option<Result<Vec<ResolvedAgreementKey>, MethodError>> {
                Some(self.agreement_keys(did).map_err(MethodError::from))
            }

            fn resolve_deny_set(&self, did: &str) -> Option<Result<BTreeSet<String>, MethodError>> {
                Some(self.deny_set(did).map_err(MethodError::from))
            }

            fn resolve_deny_set_with_reason(
                &self,
                did: &str,
            ) -> Option<kokuin_token::DenySetResult> {
                Some(self.deny_set(did).map_err(|error| {
                    let reason = error.reason();
                    (error.into(), reason)
                }))
            }

            fn resolve_member(
                &self,
                subject: &str,
                member: &MemberQuery,
            ) -> Option<Result<ResolvedMember, MethodError>> {
                Some(self.member(subject, member).map_err(MethodError::from))
            }

            fn resolve_member_historic(
                &self,
                subject: &str,
                member: &MemberQuery,
            ) -> Option<Result<ResolvedHistoricMember, MethodError>> {
                Some(
                    self.member_historic(subject, member)
                        .map_err(MethodError::from),
                )
            }
        }
    };
}

answers!(ControllerResolver);
answers!(FrozenResolver<'_>);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::canonical::MAX_INPUT_DEPTH;
    use crate::fold::fold_log;

    #[test]
    fn decodes_each_selected_signing_key_once_in_a_frozen_fold() {
        use crate::keys::{DECODE_CALLS, encode_key};
        use kokuin_crypto::{AgreementAlgorithm, Algorithm, composite};
        use kokuin_token::KeyAlgorithm;
        use sozai_codec::base64url;
        use sozai_json::canonical;

        let key = encode_key(
            KeyAlgorithm::Signature(Algorithm::Composite),
            &composite::public_key(&[7; 64]),
        );
        let next = encode_key(
            KeyAlgorithm::Signature(Algorithm::Composite),
            &composite::public_key(&[8; 64]),
        );
        let agreement = encode_key(
            KeyAlgorithm::Agreement(AgreementAlgorithm::X_WING),
            &[3; 1216],
        );
        let inception = json!({"v":1,"t":"icp","g":0,"s":0,"crit":true,
            "k":[key],"ka":[agreement],"n":[crate::canonical::digest_of(&json!(next))],
            "kt":1,"nt":1,"r":"recovery"});
        let did = crate::did_from_inception(&inception);
        let rotation = json!({"v":1,"t":"rot","i":did,"g":0,"s":1,"crit":true,
            "p":crate::canonical::digest_of(&inception),"k":[next],"ka":[agreement],
            "n":[crate::canonical::digest_of(&json!(key))],"kt":1,"nt":1,"m":[],"d":[]});
        let sig0 = base64url::encode(&composite::sign(
            &[7; 64],
            canonical::stringify(&inception).unwrap().as_bytes(),
        ));
        let sig1 = base64url::encode(&composite::sign(
            &[8; 64],
            canonical::stringify(&rotation).unwrap().as_bytes(),
        ));
        let log = json!({"chain":[{"event":inception,"sigs":[sig0]},{"event":rotation,"sigs":[sig1]}],"events":[]});
        let resolver = ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone()))));
        let frozen = resolver.frozen();
        let header = ResolveIssuerHeader {
            kid: Some(json!(crate::key_target(&next))),
        };
        let mut first = frozen.resolve(&did, &header).unwrap();
        let expected = first.public_key.clone();
        first.public_key.fill(0);
        DECODE_CALLS.set(0);
        assert_eq!(frozen.resolve(&did, &header).unwrap().public_key, expected);
        assert_eq!(DECODE_CALLS.get(), 0);
        let old = ResolveIssuerHeader {
            kid: Some(json!(crate::key_target(&key))),
        };
        assert!(frozen.resolve_historic(&did, &old).unwrap().is_ok());
        assert_eq!(DECODE_CALLS.get(), 1);
        DECODE_CALLS.set(0);
        assert!(frozen.resolve_historic(&did, &old).unwrap().is_ok());
        assert_eq!(DECODE_CALLS.get(), 0);
        assert!(resolver.frozen().resolve(&did, &header).is_ok());
        assert_eq!(DECODE_CALLS.get(), 1);
    }

    fn deep_log(depth: usize) -> Value {
        let mut inner = json!(0);
        for _ in 0..depth {
            inner = Value::Array(vec![inner]);
        }
        let mut log = serde_json::Map::new();
        log.insert("chain".into(), Value::Array(vec![inner]));
        log.insert("events".into(), json!([]));
        Value::Object(log)
    }

    #[test]
    fn over_deep_logs_are_malformed_without_recursion() {
        let deep = deep_log(200_000);
        let failure = fold_log("did:kokuin:zX", &deep).unwrap_err();
        assert_eq!((failure.reason.as_str(), failure.index), (MALFORMED_LOG, 0));
        dismantle(deep);

        let resolver = ControllerResolver::new(Box::new(|_| Ok(Some(deep_log(200_000)))));
        let error = resolver
            .signing_key("did:kokuin:zX", &ResolveIssuerHeader::default(), false)
            .unwrap_err();
        assert_eq!(
            error.message(),
            "Controller resolver: invalid log for did:kokuin:zX: malformed log at event 0"
        );
    }

    fn nested(depth: usize) -> Value {
        let mut inner = json!(0);
        for _ in 0..depth {
            inner = Value::Array(vec![inner]);
        }
        inner
    }

    fn empty_chain_with_deep(key: &str) -> Value {
        let mut log = serde_json::Map::new();
        log.insert("chain".into(), json!([]));
        log.insert("events".into(), json!([]));
        let deep = nested(200_000);
        match key {
            "events" => log.insert(key.into(), Value::Array(vec![deep])),
            _ => log.insert(key.into(), deep),
        };
        Value::Object(log)
    }

    fn on_small_stack(body: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(body)
            .expect("spawn")
            .join()
            .expect("no panic");
    }

    #[test]
    fn every_path_drops_a_loaded_log_without_recursion() {
        for key in ["events", "extra"] {
            on_small_stack(move || {
                let resolver = ControllerResolver::new(Box::new(move |_| {
                    Ok(Some(empty_chain_with_deep(key)))
                }));
                let header = ResolveIssuerHeader::default();
                let expected = if key == "extra" {
                    "Controller resolver: invalid log for did:kokuin:zX: malformed log at event 0"
                } else {
                    "Unknown DID: did:kokuin:zX"
                };
                let error = resolver.signing_key("did:kokuin:zX", &header, false);
                assert_eq!(error.unwrap_err().message(), expected, "{key}");
                let error = resolver
                    .frozen()
                    .signing_key("did:kokuin:zX", &header, true);
                assert_eq!(error.unwrap_err().message(), expected);
            });
        }
        on_small_stack(|| {
            let store = Arc::new(crate::MemoryLogStore::default());
            let resolver = ControllerResolver::new(Box::new(|_| Ok(Some(deep_log(200_000)))))
                .with_history(store);
            let error = resolver.deny_set("did:kokuin:zX").unwrap_err();
            assert_eq!(
                error.message(),
                "Controller resolver: invalid log for did:kokuin:zX: malformed log at event 0"
            );
        });
    }

    #[test]
    fn a_log_within_the_bound_refuses_only_its_over_deep_entry() {
        let log = deep_log(MAX_INPUT_DEPTH - 2);
        let failure = fold_log("did:kokuin:zX", &log).unwrap_err();
        assert_eq!(
            (failure.reason.as_str(), failure.index),
            ("malformed event", 0)
        );
    }
}
