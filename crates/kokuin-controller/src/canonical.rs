use kokuin_token::multibase;
use serde_json::Value;
use sozai_json::canonical;

pub const MAX_CANONICAL_DEPTH: usize = 64;

pub fn is_canonicalizable(value: &Value) -> bool {
    let mut stack = vec![(value, 1usize)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_CANONICAL_DEPTH {
            return false;
        }
        match value {
            Value::Array(items) => stack.extend(items.iter().map(|item| (item, depth + 1))),
            Value::Object(map) => stack.extend(map.values().map(|item| (item, depth + 1))),
            _ => {}
        }
    }
    true
}

pub fn canonical_text(value: &Value) -> Option<String> {
    if !is_canonicalizable(value) {
        return None;
    }
    canonical::stringify(value).ok()
}

pub fn try_digest_of(value: &Value) -> Option<String> {
    canonical_text(value)
        .and_then(|text| multibase::encode(&multibase::multihash_sha256(text.as_bytes())).ok())
}

pub(crate) fn digest_of(value: &Value) -> String {
    let digest = try_digest_of(value);
    debug_assert!(
        digest.is_some(),
        "digest_of called on an uncanonicalizable value"
    );
    digest.unwrap_or_default()
}

pub use sozai_json::json::MAX_DEPTH as MAX_INPUT_DEPTH;
pub(crate) use sozai_json::json::dismantle;

pub(crate) fn within_input_depth(value: &Value) -> bool {
    sozai_json::json::check_value_depth(value, MAX_INPUT_DEPTH)
}

pub fn digest_of_str(text: &str) -> String {
    digest_of(&Value::String(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn nest(depth: usize) -> Value {
        (1..depth).fold(json!(0), |inner, _| Value::Array(vec![inner]))
    }

    #[test]
    fn depth_bound_matches_typescript() {
        assert!(is_canonicalizable(&nest(64)));
        assert!(!is_canonicalizable(&nest(65)));
    }

    #[test]
    fn input_depth_counts_containers_and_dismantles_deep_values() {
        assert!(within_input_depth(&nest(MAX_INPUT_DEPTH + 1)));
        assert!(!within_input_depth(&nest(MAX_INPUT_DEPTH + 2)));
        let deep = nest(200_000);
        assert!(!within_input_depth(&deep));
        dismantle(deep);
    }
}
