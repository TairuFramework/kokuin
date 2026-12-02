//! Golden vector parity with `@kokuin/capability`.
//!
//! The vector file is the one `packages/capability/test/golden.test.ts` writes from the real TS
//! checks. Each case names its `kind`, the function run with its `input`. Every case is checked on
//! its own, and a failing run lists the failing cases by name. Values are compared in canonical
//! form, so a number reads the same whichever JSON spelling produced it.

use std::collections::HashSet;

use kokuin_capability::{
    CapabilityError, ChainOptions, Permission, assert_valid_pattern, check_capability,
    check_delegation_chain, has_permission, is_match,
};
use kokuin_controller::ControllerResolver;
use kokuin_token::{
    DEFAULT_MAX_ENTRIES, DIDCache, DIDMethodResolver, DIDResolver, InMemoryDIDCache, peer4,
};
use serde_json::{Map, Value, json};
use sozai_codec::canonical;

const VECTORS: &str = include_str!("../../../packages/capability/test/golden/capability.json");

const PATTERN_KINDS: [&str; 3] = ["hasPermission", "isMatch", "assertValidPattern"];
const CHAIN_KINDS: [&str; 2] = ["checkCapability", "checkDelegationChain"];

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
    assert_eq!(cases.len(), 479, "case count");
    cases
}

fn kind(case: &Case) -> &str {
    case.input["kind"].as_str().unwrap_or("")
}

fn str_of<'a>(input: &'a Value, key: &str) -> Result<&'a str, String> {
    input[key]
        .as_str()
        .ok_or_else(|| format!("input.{key} is not a string"))
}

fn capability_error(error: &CapabilityError) -> Value {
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

/// The `peerResolver` input: each DID key answered with the document of the long form it maps to.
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

/// The `cache` input: a fresh cache seeded with the document of each long form listed.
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

/// The `controllerLogs` input: a stateless `did:kokuin` resolver answering from the map.
fn controller_resolver(input: &Value) -> Option<ControllerResolver> {
    let logs = input.get("controllerLogs")?.clone();
    Some(ControllerResolver::new(Box::new(move |did: &str| {
        Ok(logs.get(did).cloned())
    })))
}

fn run_chain(case: &Case) -> Result<Value, String> {
    let input = &case.input;
    let controller = controller_resolver(input);
    let frozen = controller.as_ref().map(ControllerResolver::frozen);
    let methods: Vec<&dyn DIDMethodResolver> = frozen
        .iter()
        .map(|frozen| frozen as &dyn DIDMethodResolver)
        .collect();
    let cache = seeded_cache(input)?;
    let peer_resolver = input
        .get("peerResolver")
        .map(|answers| answers.as_object().cloned().map(PeerResolver))
        .map(|resolver| resolver.ok_or("input.peerResolver is not an object"))
        .transpose()?;

    let mut options = ChainOptions::new(input["atTime"].as_f64().ok_or("input.atTime")?);
    options.methods = &methods;
    options.cache = cache.as_ref().map(|cache| cache as &dyn DIDCache);
    options.resolver = peer_resolver
        .as_ref()
        .map(|resolver| resolver as &dyn DIDResolver);
    if let Some(max_depth) = input.get("maxDepth") {
        options.max_depth = max_depth.as_u64().ok_or("input.maxDepth")? as usize;
    }
    if let Some(lifetime) = input.get("maxMemberGrantLifetime") {
        options.max_member_grant_lifetime =
            lifetime.as_f64().ok_or("input.maxMemberGrantLifetime")?;
    }

    let payload = &input["payload"];
    let outcome = match kind(case) {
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
    Ok(match outcome {
        Ok(()) => json!({ "ok": true }),
        Err(error) => capability_error(&error),
    })
}

fn same(actual: &Value, expected: &Value) -> bool {
    match (canonical::stringify(actual), canonical::stringify(expected)) {
        (Ok(actual), Ok(expected)) => actual == expected,
        _ => false,
    }
}

fn check(
    kinds: &[&str],
    select: fn(&Case) -> bool,
    count: usize,
    run: fn(&Case) -> Result<Value, String>,
) {
    let cases: Vec<Case> = load()
        .into_iter()
        .filter(|case| kinds.contains(&kind(case)) && select(case))
        .collect();
    assert_eq!(cases.len(), count, "selected case count");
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
fn golden_patterns() {
    check(&PATTERN_KINDS, |_| true, 97, run_pattern);
}

/// Cases with a `revocations` key, even an empty one, carry the revocation hook: not run here.
#[test]
fn golden_chain() {
    check(
        &CHAIN_KINDS,
        |case| case.input.get("revocations").is_none(),
        317,
        run_chain,
    );
}
