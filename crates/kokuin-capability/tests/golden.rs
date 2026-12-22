use std::collections::{BTreeSet, HashSet};

use kokuin_capability::{
    CapabilityError, ChainOptions, Permission, RevocationCheck, RevocationChecker,
    RevocationLookup, RevocationVerify, assert_valid_pattern, check_capability,
    check_delegation_chain, has_permission, is_match,
};
use kokuin_controller::ControllerResolver;
use kokuin_token::{
    DEFAULT_MAX_ENTRIES, DIDCache, DIDMethodResolver, DIDResolver, InMemoryDIDCache, MemberQuery,
    MethodError, ResolveIssuerHeader, ResolvedAgreementKey, ResolvedHistoricMember, ResolvedMember,
    ResolvedSigningKey, SignatureAlgorithm, VerifiedToken, decode_signed_token, peer4,
};
use serde_json::{Map, Value, json};
use sozai_json::canonical;

const VECTORS: &str = include_str!("../../../packages/capability/test/golden/capability.json");

const PATTERN_KINDS: [&str; 3] = ["hasPermission", "isMatch", "assertValidPattern"];
const CHAIN_KINDS: [&str; 2] = ["checkCapability", "checkDelegationChain"];
const REVOCATION_KIND: &str = "revocationCheck";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Runner {
    Patterns,
    Chain,
    Revocation,
}

struct Case {
    name: String,
    input: Value,
    expected: Value,
}

fn load() -> Vec<Case> {
    let file: Value = serde_json::from_str(VECTORS).expect("golden file is JSON");
    assert_eq!(file["version"], json!(1), "golden format version");
    let cases: Vec<Case> = file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|case| Case {
            name: case["name"].as_str().expect("name").to_owned(),
            input: case["input"].clone(),
            expected: case["expected"].clone(),
        })
        .collect();
    let names: HashSet<&str> = cases.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(names.len(), cases.len(), "duplicate case names");
    cases
}

fn kind(case: &Case) -> &str {
    case.input["kind"].as_str().unwrap_or("")
}

fn runner_of(case: &Case) -> Option<Runner> {
    let kind = kind(case);
    if PATTERN_KINDS.contains(&kind) {
        Some(Runner::Patterns)
    } else if kind == REVOCATION_KIND {
        Some(Runner::Revocation)
    } else if CHAIN_KINDS.contains(&kind) {
        Some(match case.input.get("revocations") {
            Some(_) => Runner::Revocation,
            None => Runner::Chain,
        })
    } else {
        None
    }
}

fn str_of<'a>(input: &'a Value, key: &str) -> Result<&'a str, String> {
    input[key]
        .as_str()
        .ok_or_else(|| format!("input.{key} is not a string"))
}

fn capability_error(error: &CapabilityError) -> Value {
    if let Some(reason) = error.reason() {
        return json!({ "reason": reason.name, "message": error.to_string() });
    }
    json!({ "error": error.name(), "message": error.message() })
}

fn permission(input: &Value, key: &str) -> Result<Permission, String> {
    Permission::from_value(&input[key]).map_err(|error| format!("input.{key}: {error}"))
}

fn has_permission_case(input: &Value) -> Result<Value, String> {
    let granted = permission(input, "granted")?;
    let expected = permission(input, "expected")?;
    Ok(json!({ "ok": has_permission(&granted, &expected) }))
}

fn is_match_case(input: &Value) -> Result<Value, String> {
    Ok(json!({ "ok": is_match(str_of(input, "actual")?, str_of(input, "expected")?) }))
}

fn assert_valid_pattern_case(input: &Value) -> Result<Value, String> {
    let pattern = &input["pattern"];
    let patterns: Vec<&str> = match pattern {
        Value::String(single) => vec![single.as_str()],
        Value::Array(entries) => entries
            .iter()
            .map(|entry| entry.as_str().ok_or("input.pattern entry is not a string"))
            .collect::<Result<_, _>>()?,
        _ => return Err("input.pattern is not a string or an array".into()),
    };
    Ok(
        match patterns.into_iter().try_for_each(assert_valid_pattern) {
            Ok(()) => json!({ "ok": true }),
            Err(error) => capability_error(&error),
        },
    )
}

fn run_pattern(case: &Case) -> Result<Value, String> {
    let input = &case.input;
    match kind(case) {
        "hasPermission" => has_permission_case(input),
        "isMatch" => is_match_case(input),
        "assertValidPattern" => assert_valid_pattern_case(input),
        other => Err(format!("no pattern runner for kind {other}")),
    }
}

struct PeerResolver(Map<String, Value>);

impl DIDResolver for PeerResolver {
    fn resolve(&self, did: &str) -> Result<Option<Value>, String> {
        match self.0.get(did).and_then(Value::as_str) {
            None => Ok(None),
            Some(long_form) => peer4::decode(long_form, None)
                .map(|decoded| Some(decoded.doc.into_value()))
                .map_err(|error| error.to_string()),
        }
    }
}

fn seeded_cache(input: &Value) -> Result<Option<InMemoryDIDCache>, String> {
    let Some(long_forms) = input.get("cache") else {
        return Ok(None);
    };
    let cache = InMemoryDIDCache::new(DEFAULT_MAX_ENTRIES).map_err(|error| error.to_string())?;
    for long_form in long_forms.as_array().ok_or("input.cache is not an array")? {
        let long_form = long_form
            .as_str()
            .ok_or("input.cache entry is not a string")?;
        let decoded = peer4::decode(long_form, None).map_err(|error| error.to_string())?;
        cache
            .set(&decoded.short_form, decoded.doc.as_value())
            .map_err(|error| error.to_string())?;
    }
    Ok(Some(cache))
}

fn controller_resolver(input: &Value) -> Option<ControllerResolver> {
    let logs = input.get("controllerLogs")?.clone();
    Some(ControllerResolver::new(Box::new(move |did: &str| {
        Ok(logs.get(did).cloned())
    })))
}

struct MemoryLookup {
    entries: Vec<(String, String, String)>,
    fault: bool,
}

impl MemoryLookup {
    fn from_input(input: &Value) -> Result<Self, String> {
        let entries = input["revocations"]
            .as_array()
            .ok_or("input.revocations is not an array")?
            .iter()
            .map(|entry| {
                Ok((
                    str_of(entry, "jti")?.to_owned(),
                    str_of(entry, "issuer")?.to_owned(),
                    str_of(entry, "record")?.to_owned(),
                ))
            })
            .collect::<Result<_, String>>()?;
        let fault = match input.get("revocationFault") {
            None => false,
            Some(fault) => fault.as_bool().ok_or("input.revocationFault")?,
        };
        Ok(Self { entries, fault })
    }
}

impl RevocationLookup for MemoryLookup {
    fn get(&self, jti: &str, issuer: &str) -> Result<Option<String>, CapabilityError> {
        if self.fault {
            return Err(CapabilityError::Backend(
                "revocation backend unavailable".into(),
            ));
        }
        Ok(self
            .entries
            .iter()
            .find(|(entry_jti, entry_issuer, _)| entry_jti == jti && entry_issuer == issuer)
            .map(|(_, _, record)| record.clone()))
    }
}

struct Stripped<'a> {
    inner: &'a dyn DIDMethodResolver,
    member: bool,
    deny_set: bool,
}

impl<'a> Stripped<'a> {
    fn from_input(input: &Value, inner: &'a dyn DIDMethodResolver) -> Result<Self, String> {
        let mut stripped = Self {
            inner,
            member: false,
            deny_set: false,
        };
        let Some(methods) = input.get("stripMethods") else {
            return Ok(stripped);
        };
        for method in methods
            .as_array()
            .ok_or("input.stripMethods is not an array")?
        {
            match method.as_str() {
                Some("resolveMember") => stripped.member = true,
                Some("resolveDenySet") => stripped.deny_set = true,
                _ => return Err(format!("input.stripMethods entry {method}")),
            }
        }
        Ok(stripped)
    }
}

impl DIDMethodResolver for Stripped<'_> {
    fn method(&self) -> &str {
        self.inner.method()
    }

    fn resolve(
        &self,
        did: &str,
        header: &ResolveIssuerHeader,
    ) -> Result<ResolvedSigningKey, MethodError> {
        self.inner.resolve(did, header)
    }

    fn resolve_historic(
        &self,
        did: &str,
        header: &ResolveIssuerHeader,
    ) -> Option<Result<ResolvedSigningKey, MethodError>> {
        self.inner.resolve_historic(did, header)
    }

    fn resolve_agreement_key(
        &self,
        did: &str,
    ) -> Option<Result<Vec<ResolvedAgreementKey>, MethodError>> {
        self.inner.resolve_agreement_key(did)
    }

    fn resolve_deny_set(&self, did: &str) -> Option<Result<BTreeSet<String>, MethodError>> {
        if self.deny_set {
            return None;
        }
        self.inner.resolve_deny_set(did)
    }

    fn resolve_deny_set_with_reason(&self, did: &str) -> Option<kokuin_token::DenySetResult> {
        if self.deny_set {
            return None;
        }
        self.inner.resolve_deny_set_with_reason(did)
    }

    fn resolve_member(
        &self,
        subject: &str,
        member: &MemberQuery,
    ) -> Option<Result<ResolvedMember, MethodError>> {
        if self.member {
            return None;
        }
        self.inner.resolve_member(subject, member)
    }

    fn resolve_member_historic(
        &self,
        subject: &str,
        member: &MemberQuery,
    ) -> Option<Result<ResolvedHistoricMember, MethodError>> {
        self.inner.resolve_member_historic(subject, member)
    }
}

fn with_resolution<T>(
    input: &Value,
    run: impl FnOnce(RevocationVerify) -> Result<T, String>,
) -> Result<T, String> {
    let controller = controller_resolver(input);
    let frozen = controller.as_ref().map(ControllerResolver::frozen);
    let stripped = frozen
        .as_ref()
        .map(|frozen| Stripped::from_input(input, frozen))
        .transpose()?;
    let methods: Vec<&dyn DIDMethodResolver> = stripped
        .iter()
        .map(|stripped| stripped as &dyn DIDMethodResolver)
        .collect();
    let cache = seeded_cache(input)?;
    let peer_resolver = input
        .get("peerResolver")
        .map(|answers| answers.as_object().cloned().map(PeerResolver))
        .map(|resolver| resolver.ok_or("input.peerResolver is not an object"))
        .transpose()?;
    run(RevocationVerify {
        methods: &methods,
        cache: cache.as_ref().map(|cache| cache as &dyn DIDCache),
        resolver: peer_resolver
            .as_ref()
            .map(|resolver| resolver as &dyn DIDResolver),
    })
}

fn outcome(result: Result<(), CapabilityError>) -> Value {
    match result {
        Ok(()) => json!({ "ok": true }),
        Err(error) => capability_error(&error),
    }
}

fn run_chain(case: &Case) -> Result<Value, String> {
    with_resolution(&case.input, |resolution| run_chain_with(case, resolution))
}

fn run_chain_with(case: &Case, resolution: RevocationVerify) -> Result<Value, String> {
    let input = &case.input;
    let mut options = ChainOptions::new(input["atTime"].as_f64().ok_or("input.atTime")?);
    options.methods = resolution.methods;
    options.cache = resolution.cache;
    options.resolver = resolution.resolver;
    let lookup = match input.get("revocations") {
        Some(_) => Some(MemoryLookup::from_input(input)?),
        None => None,
    };
    let checker = lookup
        .as_ref()
        .map(|lookup| RevocationChecker::new(lookup, resolution));
    options.revocation = checker
        .as_ref()
        .map(|checker| checker as &dyn RevocationCheck);
    if let Some(max_depth) = input.get("maxDepth") {
        options.max_depth = max_depth.as_u64().ok_or("input.maxDepth")? as usize;
    }
    if let Some(lifetime) = input.get("maxMemberGrantLifetime") {
        options.max_member_grant_lifetime =
            lifetime.as_f64().ok_or("input.maxMemberGrantLifetime")?;
    }

    let payload = &input["payload"];
    let result = match kind(case) {
        "checkCapability" => check_capability(&permission(input, "permission")?, payload, &options),
        "checkDelegationChain" => {
            let capabilities = input["capabilities"]
                .as_array()
                .ok_or("input.capabilities is not an array")?
                .iter()
                .map(|token| {
                    token
                        .as_str()
                        .map(str::to_owned)
                        .ok_or("input.capabilities entry")
                })
                .collect::<Result<Vec<_>, _>>()?;
            check_delegation_chain(payload, &capabilities, &options)
        }
        other => return Err(format!("no chain runner for kind {other}")),
    };
    Ok(outcome(result))
}

fn run_revocation_check(case: &Case) -> Result<Value, String> {
    let input = &case.input;
    let raw = str_of(input, "token")?;
    let decoded = decode_signed_token(raw).map_err(|error| format!("input.token: {error}"))?;
    let token = VerifiedToken {
        verified_for: kokuin_token::KeyPurpose::Authority,
        data: decoded.data,
        header: decoded.header,
        payload: decoded.payload,
        signature: decoded.signature,
        public_key: Vec::new(),
        alg: SignatureAlgorithm::Ed25519,
    };
    let lookup = MemoryLookup::from_input(input)?;
    with_resolution(input, |resolution| {
        Ok(outcome(
            RevocationChecker::new(&lookup, resolution).check(&token, raw),
        ))
    })
}

fn run_revocation(case: &Case) -> Result<Value, String> {
    match kind(case) {
        REVOCATION_KIND => run_revocation_check(case),
        _ => run_chain(case),
    }
}

fn same(actual: &Value, expected: &Value) -> bool {
    match (canonical::stringify(actual), canonical::stringify(expected)) {
        (Ok(actual), Ok(expected)) => actual == expected,
        _ => false,
    }
}

fn check(runner: Runner, run: fn(&Case) -> Result<Value, String>) {
    let cases: Vec<Case> = load()
        .into_iter()
        .filter(|case| runner_of(case) == Some(runner))
        .collect();
    assert!(!cases.is_empty(), "no cases for {runner:?}");
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| match run(case) {
            Ok(actual) if same(&actual, &case.expected) => None,
            Ok(actual) => Some(format!(
                "{}: expected {}, got {actual}",
                case.name, case.expected
            )),
            Err(why) => Some(format!("{}: {why}", case.name)),
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} golden cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn golden_coverage() {
    let cases = load();
    let unrouted: Vec<&str> = cases
        .iter()
        .filter(|case| runner_of(case).is_none())
        .map(|case| case.name.as_str())
        .collect();
    assert!(unrouted.is_empty(), "cases with no runner: {unrouted:?}");
    let in_file: BTreeSet<&str> = cases.iter().map(kind).collect();
    let handled: BTreeSet<&str> = PATTERN_KINDS
        .iter()
        .chain(&CHAIN_KINDS)
        .chain(&[REVOCATION_KIND])
        .copied()
        .collect();
    assert_eq!(in_file, handled, "kinds in the file");
}

#[test]
fn golden_patterns() {
    check(Runner::Patterns, run_pattern);
}

#[test]
fn golden_chain() {
    check(Runner::Chain, run_chain);
}

#[test]
fn golden_revocation() {
    check(Runner::Revocation, run_revocation);
}

#[test]
fn missing_peer4_document_escapes_revocation_check() {
    let mut case = load()
        .into_iter()
        .find(|case| case.name == "unit: revocation: revocation a short-form did:peer:4 record revokes when the checker is given a resolver (resolver)")
        .unwrap();
    let issuer = case.input["revocations"][0]["issuer"]
        .as_str()
        .unwrap()
        .to_owned();
    case.input["peerResolver"] = json!({});
    assert_eq!(
        run_revocation_check(&case).unwrap(),
        json!({
            "reason": "DID_DOCUMENT_MISSING",
            "message": format!("DID document missing: {issuer}"),
        })
    );
}

#[test]
fn golden_error_reasons() {
    let expected: Value = serde_json::from_str(include_str!(
        "../../../packages/capability/test/golden/error-reasons.json"
    ))
    .unwrap();
    for reason in kokuin_capability::error_registry::REASONS {
        assert_eq!(expected[reason.name], reason.code, "{}", reason.name);
    }
}
