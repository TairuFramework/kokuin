use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::{
    ResolvedAgreementKey, ResolvedSigningKey, TokenError, did_key, multibase, peer4,
    validate_did_doc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relationship {
    Authentication,
    AssertionMethod,
    KeyAgreement,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeys {
    pub write: ResolvedSigningKey,
    pub authority: ResolvedSigningKey,
    pub agreement: ResolvedAgreementKey,
}

fn malformed(reason: &str) -> TokenError {
    TokenError::MalformedDocument(reason.to_owned())
}

pub fn validate_device_document(doc: &Value) -> Result<DeviceKeys, TokenError> {
    if !validate_did_doc(doc) {
        return Err(malformed("schema"));
    }
    let methods = doc["verificationMethod"]
        .as_array()
        .ok_or_else(|| malformed("schema"))?;
    if methods.len() != 3 {
        return Err(malformed("method-count"));
    }
    let by_id: HashMap<&str, &Value> = methods
        .iter()
        .map(|method| (method["id"].as_str().unwrap(), method))
        .collect();
    if by_id.len() != 3 {
        return Err(malformed("duplicate-method"));
    }
    let mut seen = HashSet::new();
    let mut encoded_keys = HashSet::new();
    let mut refs = Vec::new();
    for relationship in ["authentication", "assertionMethod", "keyAgreement"] {
        let entries = doc[relationship]
            .as_array()
            .filter(|entries| entries.len() == 1)
            .ok_or_else(|| malformed(relationship))?;
        let id = entries[0].as_str().ok_or_else(|| malformed("schema"))?;
        let method = by_id.get(id).ok_or_else(|| malformed("missing-method"))?;
        if !seen.insert(id) || !encoded_keys.insert(method["publicKeyMultibase"].as_str().unwrap())
        {
            return Err(malformed("duplicate-relationship"));
        }
        refs.push(id);
    }
    for relationship in ["capabilityInvocation", "capabilityDelegation"] {
        if let Some(entry) = doc[relationship]
            .as_array()
            .and_then(|entries| entries.first())
        {
            if !by_id.contains_key(entry.as_str().unwrap()) {
                return Err(malformed("missing-method"));
            }
            return Err(malformed("duplicate-relationship"));
        }
    }
    let mut decoded = HashMap::new();
    for method in methods {
        if method["type"] != "Multikey" {
            return Err(malformed("method-type"));
        }
        let encoded = method["publicKeyMultibase"].as_str().unwrap();
        let bytes = multibase::decode(encoded).map_err(|_| malformed("key-length"))?;
        let signing = [
            crate::DEVICE_WRITE_ALGORITHM,
            crate::DID_ES256_ALGORITHM,
            crate::DEVICE_AUTHORITY_ALGORITHM,
        ]
        .into_iter()
        .find_map(|alg| {
            bytes.strip_prefix(alg.descriptor().multicodec).map(|key| {
                (
                    alg.as_str(),
                    key,
                    alg.descriptor().did_key_length,
                    alg.descriptor().max_encoded_key,
                )
            })
        });
        let agreement = crate::DEVICE_AGREEMENT_ALGORITHM.descriptor();
        let entry = signing
            .or_else(|| {
                bytes.strip_prefix(agreement.multicodec).map(|key| {
                    (
                        crate::DEVICE_AGREEMENT_ALGORITHM.as_str(),
                        key,
                        agreement.public_key_length,
                        agreement.max_encoded_key,
                    )
                })
            })
            .ok_or_else(|| malformed("unknown-codec"))?;
        if entry.1.len() != entry.2 || multibase::js_length(encoded) > entry.3 {
            return Err(malformed("key-length"));
        }
        decoded.insert(method["id"].as_str().unwrap(), (entry.0, entry.1.to_vec()));
    }
    let write = &decoded[refs[0]];
    let authority = &decoded[refs[1]];
    let agreement = &decoded[refs[2]];
    if write.0 != crate::DEVICE_WRITE_ALGORITHM.as_str() {
        return Err(malformed("authentication"));
    }
    if authority.0 != crate::DEVICE_AUTHORITY_ALGORITHM.as_str() {
        return Err(malformed("assertionMethod"));
    }
    if agreement.0 != crate::DEVICE_AGREEMENT_ALGORITHM.as_str() {
        return Err(malformed("keyAgreement"));
    }
    if write.1 == authority.1[1952..] {
        return Err(malformed("reused-write-key"));
    }
    Ok(DeviceKeys {
        write: ResolvedSigningKey {
            alg: crate::DEVICE_WRITE_ALGORITHM,
            public_key: write.1.clone(),
        },
        authority: ResolvedSigningKey {
            alg: crate::DEVICE_AUTHORITY_ALGORITHM,
            public_key: authority.1.clone(),
        },
        agreement: ResolvedAgreementKey {
            alg: crate::DEVICE_AGREEMENT_ALGORITHM,
            public_key: agreement.1.clone(),
        },
    })
}

pub fn signing_keys_of(did: &str, relationship: Relationship) -> Option<Vec<ResolvedSigningKey>> {
    if crate::is_key_did(did) {
        if relationship != Relationship::Authentication {
            return None;
        }
        return did_key::decode(did)
            .ok()
            .map(|(alg, public_key)| vec![ResolvedSigningKey { alg, public_key }]);
    }
    if !peer4::is_device_did(did) || crate::is_short_device_did(did) {
        return None;
    }
    let (_, doc) = peer4::validate_long_form(did).ok()?;
    let keys = validate_device_document(doc.as_value()).ok()?;
    match relationship {
        Relationship::Authentication => Some(vec![keys.write]),
        Relationship::AssertionMethod => Some(vec![keys.authority]),
        Relationship::KeyAgreement => None,
    }
}
