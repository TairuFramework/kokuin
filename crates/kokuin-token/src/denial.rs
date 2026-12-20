use crate::{OrderedSet, did_key, multibase, normalize_did, peer4};
use sozai_json::canonical;

fn key_target(key: &str) -> String {
    let text = canonical::stringify(&serde_json::Value::String(key.to_owned())).unwrap();
    format!(
        "#{}",
        multibase::encode(&multibase::multihash_sha256(text.as_bytes())).unwrap()
    )
}

pub fn document_denied(deny: &OrderedSet, did: &str) -> bool {
    let canonical = normalize_did(did);
    if deny
        .iter()
        .any(|entry| crate::identifiers::has_did_prefix(entry) && normalize_did(entry) == canonical)
    {
        return true;
    }
    if crate::is_key_did(did) {
        let key = &did[crate::KEY_DID_PREFIX.len()..];
        return did_key::decode(did).is_err() || deny.contains(&key_target(key));
    }
    if crate::is_short_device_did(did) {
        return deny.iter().any(|entry| entry.starts_with('#'));
    }
    if !peer4::is_device_did(did) {
        return false;
    }
    let Ok(decoded) = peer4::decode(did, None) else {
        return true;
    };
    decoded.doc.as_value()["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .any(|method| deny.contains(&key_target(method["publicKeyMultibase"].as_str().unwrap())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn aliases_did_key_and_malformed_documents_match_typescript() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../packages/token/test/fixtures/document-denials.json"
        ))
        .unwrap();
        let peer = peer4::encode(&fixtures["doc"]).unwrap();
        let key = fixtures["doc"]["verificationMethod"][0]["publicKeyMultibase"]
            .as_str()
            .unwrap();
        let did = format!("did:key:{key}");
        assert!(document_denied(
            &[peer.long_form].into_iter().collect(),
            &peer.short_form
        ));
        assert!(document_denied(
            &[key_target(key)].into_iter().collect(),
            &did
        ));
        assert!(document_denied(&[did.clone()].into_iter().collect(), &did));
        assert!(!document_denied(&[key].into_iter().collect(), &did));
        for method in fixtures["doc"]["verificationMethod"].as_array().unwrap() {
            assert!(document_denied(
                &[key_target(method["publicKeyMultibase"].as_str().unwrap())]
                    .into_iter()
                    .collect(),
                &peer.short_form
            ));
        }
        assert!(!document_denied(
            &["did:kokuin:other"].into_iter().collect(),
            &peer.short_form
        ));
        let empty = OrderedSet::new();
        assert!(!document_denied(&empty, &peer.short_form));
        assert!(!document_denied(&empty, "did:kokuin:unresolved"));
        for malformed in ["did:peer:4zBroken:zBroken", "did:key:zBroken"] {
            assert!(document_denied(&empty, malformed));
        }
    }
}
