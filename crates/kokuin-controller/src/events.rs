use kokuin_crypto::Algorithm;
use serde_json::Value;
use sozai_codec::base64url;

use crate::canonical::{canonical_text, digest_of, digest_of_str};
use crate::js::{is_safe_integer, prop, prop_is, strict_eq_number, to_number};
use crate::keys::{KeyAlgorithm, try_decode_key_in};
use crate::policy::{CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS};

pub use kokuin_token::CONTROLLER_DID_PREFIX as DID_PREFIX;

pub const KEY_TARGET_PREFIX: &str = "#";

#[cfg(test)]
thread_local! {
    pub(crate) static TARGET_WORK: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn key_target(key: &str) -> String {
    #[cfg(test)]
    TARGET_WORK.with_borrow_mut(|work| work.push(key.to_owned()));
    format!("{KEY_TARGET_PREFIX}{}", digest_of_str(key))
}

pub fn is_key_target(value: &str) -> bool {
    if value.len() != 48 || !value.starts_with("#z") {
        return false;
    }
    let digest = &value[1..];
    let Ok(bytes) = kokuin_token::multibase::decode(digest) else {
        return false;
    };
    bytes.len() == 34
        && bytes[0] == 0x12
        && bytes[1] == 0x20
        && kokuin_token::multibase::encode(&bytes).ok().as_deref() == Some(digest)
}

pub fn did_from_inception(event: &Value) -> String {
    format!("{DID_PREFIX}{}", digest_of(event))
}

pub(crate) fn key_list(value: Option<&Value>) -> Option<Vec<String>> {
    value?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemberEntry {
    pub did: String,
    pub key: String,
    pub add: String,
    pub lease: f64,
}

pub(crate) fn is_negative_zero(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_f64)
        .is_some_and(|number| number == 0.0 && number.is_sign_negative())
}

pub(crate) fn member_entry(value: &Value) -> Option<MemberEntry> {
    let entry = value.as_object()?;
    let lease = entry.get("lease");
    if !is_safe_integer(lease) || is_negative_zero(lease) || lease.and_then(Value::as_f64)? < 0.0 {
        return None;
    }
    Some(MemberEntry {
        did: entry.get("did")?.as_str()?.to_owned(),
        key: entry.get("key")?.as_str()?.to_owned(),
        add: entry.get("add")?.as_str()?.to_owned(),
        lease: lease?.as_f64()?,
    })
}

fn is_enforced_threshold(threshold: Option<&Value>, keys: &[String]) -> bool {
    keys.len() == 1 && strict_eq_number(threshold, 1.0)
}

fn verify_agreement_keys(ka: Option<&Value>) -> bool {
    match key_list(ka) {
        Some(keys) if keys.len() == 1 => keys.iter().all(|key| {
            matches!(
                try_decode_key_in(key, &[], CONTROLLER_AGREEMENT_ALGORITHMS),
                Some((KeyAlgorithm::Agreement(_), _))
            )
        }),
        _ => false,
    }
}

fn decode_signature(sig: &Value) -> Option<Vec<u8>> {
    let text = sig.as_str()?;
    if text.contains('=') {
        return None;
    }
    base64url::decode(text).ok()
}

pub fn verify_signatures(
    event: &Value,
    sigs: &[Value],
    keys: &[String],
    signing: &[Algorithm],
) -> bool {
    if sigs.len() != 1 || keys.len() != 1 {
        return false;
    }
    let Some(text) = canonical_text(event) else {
        return false;
    };
    let mut items = Vec::with_capacity(sigs.len());
    for (sig, key) in sigs.iter().zip(keys) {
        let Some((KeyAlgorithm::Signature(algorithm), public_key)) =
            try_decode_key_in(key, signing, &[])
        else {
            return false;
        };
        let Some(signature) = decode_signature(sig) else {
            return false;
        };
        items.push((algorithm, signature, public_key));
    }
    items.iter().all(|(algorithm, signature, public_key)| {
        kokuin_crypto::verify(*algorithm, signature, text.as_bytes(), public_key)
    })
}

fn is_published_rotate(event: &Value) -> Option<(Vec<String>, Vec<String>)> {
    let k = key_list(prop(event, "k"))?;
    let n = key_list(prop(event, "n"))?;
    let seal_ok = match prop(event, "a") {
        None | Some(Value::Null) | Some(Value::String(_)) => true,
        Some(_) => false,
    };
    (is_enforced_threshold(prop(event, "kt"), &k)
        && is_enforced_threshold(prop(event, "nt"), &n)
        && k.iter()
            .all(|key| try_decode_key_in(key, CONTROLLER_SIGNING_ALGORITHMS, &[]).is_some())
        && seal_ok
        && prop(event, "r").is_none())
    .then_some((k, n))
}

pub(crate) fn verify_inception(event: &Value, sigs: &[Value], did: &str) -> bool {
    if !prop_is(event, "t", "icp") || prop(event, "i").is_some() {
        return false;
    }
    if !strict_eq_number(prop(event, "g"), 0.0) || !strict_eq_number(prop(event, "s"), 0.0) {
        return false;
    }
    let (Some(k), Some(n), Some(Value::String(_))) = (
        key_list(prop(event, "k")),
        key_list(prop(event, "n")),
        prop(event, "r"),
    ) else {
        return false;
    };
    if !is_enforced_threshold(prop(event, "kt"), &k)
        || !is_enforced_threshold(prop(event, "nt"), &n)
    {
        return false;
    }
    if did_from_inception(event) != did {
        return false;
    }
    if !verify_agreement_keys(prop(event, "ka")) {
        return false;
    }
    verify_signatures(event, sigs, &k, CONTROLLER_SIGNING_ALGORITHMS)
}

pub(crate) fn verify_rotate(
    event: &Value,
    sigs: &[Value],
    prior_digest: &str,
    prior_next: &[String],
) -> bool {
    if !prop_is(event, "t", "rot") || !prop_is(event, "p", prior_digest) {
        return false;
    }
    let Some((k, _)) = is_published_rotate(event) else {
        return false;
    };
    if k.len() != prior_next.len() {
        return false;
    }
    if k.iter()
        .zip(prior_next)
        .any(|(key, commitment)| digest_of_str(key) != *commitment)
    {
        return false;
    }
    if !verify_agreement_keys(prop(event, "ka")) {
        return false;
    }
    verify_signatures(event, sigs, &k, CONTROLLER_SIGNING_ALGORITHMS)
}

fn is_nullish(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null))
}

pub(crate) fn verify_reset(
    event: &Value,
    sigs: &[Value],
    recovery_key: Option<&Value>,
    inception: &Value,
) -> bool {
    if !prop_is(event, "t", "rot")
        || !prop_is(event, "p", &digest_of(inception))
        || !strict_eq_number(prop(event, "s"), 0.0)
        || to_number(prop(event, "g")) < 1.0
    {
        return false;
    }
    if is_published_rotate(event).is_none() {
        return false;
    }
    if prop(event, "a").is_some() {
        return false;
    }
    let m = prop(event, "m");
    let d = prop(event, "d");
    let empty_deny = key_list(d).is_some_and(|deny| deny.is_empty());
    if prop(event, "u").is_some() && (is_nullish(m) || is_nullish(d)) {
        return false;
    }
    if if is_nullish(m) {
        !empty_deny
    } else {
        is_nullish(d)
    } {
        return false;
    }
    if m.and_then(Value::as_array).is_some_and(Vec::is_empty) && empty_deny {
        return false;
    }
    if sigs.len() != 1 {
        return false;
    }
    if !verify_agreement_keys(prop(event, "ka")) {
        return false;
    }
    let Some(revealed) = recovery_key.and_then(Value::as_str) else {
        return false;
    };
    if prop(inception, "r").and_then(Value::as_str) != Some(digest_of_str(revealed).as_str()) {
        return false;
    }
    verify_signatures(
        event,
        sigs,
        &[revealed.to_owned()],
        CONTROLLER_SIGNING_ALGORITHMS,
    )
}

#[cfg(test)]
mod tests {
    use super::member_entry;
    use serde_json::{Value, json};

    #[test]
    fn member_lease_refuses_negative_zero() {
        let mut member =
            json!({"did": "did:key:zMember", "key": "zKey", "add": "zAdd", "lease": 0});
        assert!(member_entry(&member).is_some());
        member["lease"] = serde_json::from_str::<Value>("-0").unwrap();
        assert!(member_entry(&member).is_none());
        assert!(member["lease"].as_f64().unwrap().is_sign_negative());
    }
}
