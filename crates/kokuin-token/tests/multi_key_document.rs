use kokuin_token::{
    SignatureAlgorithm, did_key,
    document::{Relationship, signing_keys_of, validate_multi_key_document},
    multibase, peer4,
};
use serde_json::{Value, json};

fn fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/multi-key-documents.json"
    ))
    .unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn canonical(value: &Value) -> String {
    serde_json::to_string(value).unwrap()
}

#[test]
fn shared_multi_key_documents() {
    for fixture in fixtures().as_array().unwrap() {
        let result = validate_multi_key_document(&fixture["doc"]);
        if fixture.get("expected").is_some() {
            let keys = result.unwrap();
            assert_eq!(hex(&keys.write.public_key), fixture["expected"]["write"]);
            assert_eq!(
                hex(&keys.authority.public_key),
                fixture["expected"]["authority"]
            );
            assert_eq!(
                hex(&keys.agreement.public_key),
                fixture["expected"]["agreement"]
            );
        } else {
            let encoded = unchecked_long_form(&fixture["doc"]);
            assert!(
                peer4::decode(&encoded, None)
                    .unwrap_err()
                    .to_string()
                    .contains(fixture["reason"].as_str().unwrap())
            );
            assert_eq!(
                result.unwrap_err().to_string(),
                fixture["reason"].as_str().unwrap(),
                "{}",
                fixture["name"]
            );
        }
    }
}
#[test]
fn signing_relationships() {
    let doc = &fixtures()[0]["doc"];
    let keys = validate_multi_key_document(doc).unwrap();
    let forms = peer4::encode(doc).unwrap();
    assert_eq!(
        signing_keys_of(&forms.long_form, Relationship::AssertionMethod),
        Some(vec![keys.authority])
    );
    assert_eq!(
        signing_keys_of(&forms.long_form, Relationship::Authentication),
        Some(vec![keys.write.clone()])
    );
    assert_eq!(
        signing_keys_of(&forms.long_form, Relationship::KeyAgreement),
        None
    );
    let did = did_key::encode(SignatureAlgorithm::Ed25519, &keys.write.public_key).unwrap();
    assert_eq!(signing_keys_of(&did, Relationship::AssertionMethod), None);
    assert_eq!(
        signing_keys_of(&did, Relationship::Authentication),
        Some(vec![keys.write])
    );
}
#[test]
fn realistic_document_size_boundary() {
    let mut doc = fixtures()[0]["doc"].clone();
    assert_eq!(canonical(&doc).len(), 4756);
    assert_eq!(peer4::DEFAULT_MAX_DOC_SIZE, 5952);
    assert_eq!(peer4::MAX_PEER4_LONG_FORM_LENGTH, 8215);
    doc["label"] = json!("");
    doc["label"] = json!("x".repeat(peer4::DEFAULT_MAX_DOC_SIZE - canonical(&doc).len()));
    let forms = peer4::encode(&doc).unwrap();
    assert_eq!(
        peer4::decode(&forms.long_form, None)
            .unwrap()
            .doc
            .as_value(),
        &doc
    );
    doc["label"] = json!(format!("{}x", doc["label"].as_str().unwrap()));
    assert!(peer4::encode(&doc).is_err());
    assert!(multibase::encode(&vec![0; peer4::DEFAULT_MAX_DOC_SIZE + 3]).is_err());
    assert!(
        peer4::decode(&unchecked_long_form(&doc), None)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
    let max_chars = ((peer4::DEFAULT_MAX_DOC_SIZE + 2) * 138).div_ceil(100);
    assert!(multibase::decode(&format!("z{}", "2".repeat(max_chars + 1))).is_err());
}

fn base58_unbounded(bytes: &[u8]) -> String {
    let alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    let mut digits: Vec<u32> = Vec::new();
    for &byte in &bytes[zeros..] {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            carry += *digit << 8;
            *digit = carry % 58;
            carry /= 58;
        }
        while carry > 0 {
            digits.push(carry % 58);
            carry /= 58;
        }
    }
    let mut out = "1".repeat(zeros);
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(alphabet[d as usize])),
    );
    out
}

fn unchecked_long_form(doc: &Value) -> String {
    let mut tagged = vec![0x80, 0x04];
    tagged.extend_from_slice(canonical(doc).as_bytes());
    let encoded = format!("z{}", base58_unbounded(&tagged));
    let hash = multibase::encode(&multibase::multihash_sha256(encoded.as_bytes())).unwrap();
    format!("did:peer:4{hash}:{encoded}")
}

#[test]
fn reordered_member_grant() {
    let grant = include_str!("../../../packages/token/test/fixtures/reordered-member.jwt").trim();
    let token = kokuin_token::decode_signed_token(grant).unwrap();
    let did = token.payload["iss"].as_str().unwrap();
    let doc = peer4::decode(did, None).unwrap().doc;
    validate_multi_key_document(doc.as_value()).unwrap();
    let options = kokuin_token::VerifyOptions {
        at_time: Some(1_800_000_001.0),
        ..Default::default()
    };
    let error = kokuin_token::verify_token(grant, kokuin_token::KeyPurpose::Authority, &options)
        .unwrap_err();
    assert!(error.to_string().contains("Non-canonical"));
    for relationship in [Relationship::Authentication, Relationship::AssertionMethod] {
        assert!(signing_keys_of(did, relationship).is_none());
    }
}
