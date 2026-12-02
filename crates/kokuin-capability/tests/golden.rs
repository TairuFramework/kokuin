//! Golden vector parity with `@kokuin/capability`.
//!
//! The vector file is the one `packages/capability/test/golden.test.ts` writes from the real TS
//! checks. Each case names its `kind`, the function run with its `input`. Every case is checked on
//! its own, and a failing run lists the failing cases by name. Values are compared in canonical
//! form, so a number reads the same whichever JSON spelling produced it.

use std::collections::HashSet;

use kokuin_capability::{
    CapabilityError, Permission, assert_valid_pattern, has_permission, is_match,
};
use serde_json::{Value, json};
use sozai_codec::canonical;

const VECTORS: &str = include_str!("../../../packages/capability/test/golden/capability.json");

const PATTERN_KINDS: [&str; 3] = ["hasPermission", "isMatch", "assertValidPattern"];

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

fn same(actual: &Value, expected: &Value) -> bool {
    match (canonical::stringify(actual), canonical::stringify(expected)) {
        (Ok(actual), Ok(expected)) => actual == expected,
        _ => false,
    }
}

fn check(kinds: &[&str], count: usize, run: fn(&Case) -> Result<Value, String>) {
    let cases: Vec<Case> = load()
        .into_iter()
        .filter(|case| kinds.contains(&kind(case)))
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
    check(&PATTERN_KINDS, 97, run_pattern);
}
