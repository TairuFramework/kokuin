use kokuin_token::{
    DIDMethodResolver, DIDResolver, MethodError, PayloadType, ResolveIssuerHeader,
    ResolvedSigningKey, SignatureAlgorithm, SignerKind, VerifyOptions, verify_token,
};
use serde_json::Value;
use sozai_codec::base64url;

struct Document(Value);
impl DIDResolver for Document {
    fn resolve(&self, _: &str) -> Result<Option<Value>, String> {
        Ok(Some(self.0.clone()))
    }
}
struct Controller(Vec<u8>);
impl DIDMethodResolver for Controller {
    fn method(&self) -> &str {
        "kokuin"
    }
    fn resolve(&self, _: &str, _: &ResolveIssuerHeader) -> Result<ResolvedSigningKey, MethodError> {
        Ok(ResolvedSigningKey {
            alg: SignatureAlgorithm::Composite,
            public_key: self.0.clone(),
        })
    }
}

#[test]
fn payload_matrix() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/payload-matrix.json"
    ))
    .unwrap();
    let controller =
        Controller(base64url::decode(fixture["controllerPublicKey"].as_str().unwrap()).unwrap());
    let methods: [&dyn DIDMethodResolver; 1] = [&controller];
    let document = Document(fixture["doc"].clone());
    let options = VerifyOptions {
        resolver: Some(&document),
        methods: &methods,
        ..VerifyOptions::default()
    };
    let token = |name: &str| fixture["tokens"][name].as_str().unwrap();
    for row in fixture["rows"].as_array().unwrap() {
        let payload_type: PayloadType = row["payloadType"].as_str().unwrap().parse().unwrap();
        assert_eq!(payload_type.as_str(), row["payloadType"].as_str().unwrap());
        assert_eq!(
            payload_type.signer(),
            match row["signer"].as_str().unwrap() {
                "write" => SignerKind::Write,
                "authority" => SignerKind::Authority,
                _ => SignerKind::Controller,
            }
        );
        let right = row["signer"].as_str().unwrap();
        let verified = verify_token(token(right), payload_type, &options).unwrap();
        assert_eq!(verified.verified_for, payload_type);
        if right == "authority" {
            assert_eq!(
                verify_token(token("controller"), payload_type, &options)
                    .unwrap()
                    .verified_for,
                payload_type
            );
        }
        if right != "controller" {
            let short = if right == "write" {
                "shortWrite"
            } else {
                "shortAuthority"
            };
            assert_eq!(
                verify_token(token(short), payload_type, &options)
                    .unwrap()
                    .public_key,
                verified.public_key
            );
        }
        let wrong = if right == "write" {
            "authority"
        } else {
            "write"
        };
        for name in [wrong, "wrongKid", "wrongAlg", "wrongWriteAlg"] {
            assert!(
                verify_token(token(name), payload_type, &options).is_err(),
                "{payload_type:?}: {name}"
            );
        }
        assert_eq!(
            verify_token(token("classical"), payload_type, &options).is_ok(),
            right == "write"
        );
    }
    for (right, wrong, name) in [
        (PayloadType::Mutation, PayloadType::LeafCap, "write"),
        (PayloadType::LeafCap, PayloadType::Mutation, "authority"),
    ] {
        verify_token(token(name), right, &options).unwrap();
        assert!(verify_token(token(name), wrong, &options).is_err());
    }
    for (row, name) in [
        (PayloadType::Mutation, "noKidWrite"),
        (PayloadType::LeafCap, "noKidAuthority"),
    ] {
        assert!(verify_token(token(name), row, &options).is_ok());
    }
    assert!("not-a-payload".parse::<PayloadType>().is_err());
}
