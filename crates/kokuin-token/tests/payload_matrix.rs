use kokuin_token::{
    DIDMethodResolver, DIDResolver, KeyPurpose, MethodError, ResolveIssuerHeader,
    ResolvedSigningKey, SignatureAlgorithm, VerifyOptions, verify_token,
};
use serde_json::Value;
use sozai_codec::base64url;

struct Document(Value);
impl DIDResolver for Document {
    fn resolve(&self, _: &str) -> Result<Option<Value>, String> {
        Ok(Some(self.0.clone()))
    }
}
struct Controller(Vec<u8>, SignatureAlgorithm);
impl DIDMethodResolver for Controller {
    fn method(&self) -> &str {
        "kokuin"
    }
    fn resolve(&self, _: &str, _: &ResolveIssuerHeader) -> Result<ResolvedSigningKey, MethodError> {
        Ok(ResolvedSigningKey {
            alg: self.1,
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
    let controller = Controller(
        base64url::decode(fixture["controllerPublicKey"].as_str().unwrap()).unwrap(),
        SignatureAlgorithm::Composite,
    );
    let methods: [&dyn DIDMethodResolver; 1] = [&controller];
    let document = Document(fixture["doc"].clone());
    let options = VerifyOptions {
        resolver: Some(&document),
        methods: &methods,
        ..VerifyOptions::default()
    };
    let token = |name: &str| fixture["tokens"][name].as_str().unwrap();
    for (name, source) in [("esController", "es"), ("edController", "write")] {
        let verified = verify_token(token(source), KeyPurpose::Write, &options).unwrap();
        let classical = Controller(verified.public_key, verified.alg);
        let methods: [&dyn DIDMethodResolver; 1] = [&classical];
        for role in [KeyPurpose::Write, KeyPurpose::Authority] {
            assert!(
                verify_token(
                    token(name),
                    role,
                    &VerifyOptions {
                        methods: &methods,
                        ..Default::default()
                    }
                )
                .is_err()
            );
        }
    }
    for (name, expected) in [
        ("classical", [true, false]),
        ("es", [true, false]),
        ("write", [true, false]),
        ("authority", [false, true]),
        ("controller", [false, true]),
    ] {
        let accepted = [KeyPurpose::Write, KeyPurpose::Authority]
            .map(|role| verify_token(token(name), role, &options).is_ok());
        assert_eq!(accepted, expected, "{name}");
    }
    for (right, key_purpose) in [
        ("write", KeyPurpose::Write),
        ("authority", KeyPurpose::Authority),
    ] {
        let verified = verify_token(token(right), key_purpose, &options).unwrap();
        assert_eq!(verified.verified_for, key_purpose);
        if right == "authority" {
            assert_eq!(
                verify_token(token("controller"), key_purpose, &options)
                    .unwrap()
                    .verified_for,
                key_purpose
            );
        }
        {
            let short = if right == "write" {
                "shortWrite"
            } else {
                "shortAuthority"
            };
            assert_eq!(
                verify_token(token(short), key_purpose, &options)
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
                verify_token(token(name), key_purpose, &options).is_err(),
                "{key_purpose:?}: {name}"
            );
        }
        assert_eq!(
            verify_token(token("classical"), key_purpose, &options).is_ok(),
            right == "write"
        );
    }
    for (right, wrong, name) in [
        (KeyPurpose::Write, KeyPurpose::Authority, "write"),
        (KeyPurpose::Authority, KeyPurpose::Write, "authority"),
    ] {
        verify_token(token(name), right, &options).unwrap();
        assert!(verify_token(token(name), wrong, &options).is_err());
    }
    for (row, name) in [
        (KeyPurpose::Write, "noKidWrite"),
        (KeyPurpose::Authority, "noKidAuthority"),
    ] {
        assert!(verify_token(token(name), row, &options).is_ok());
    }
}

#[test]
fn did_helpers() {
    use kokuin_token::*;
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/token/test/fixtures/payload-matrix.json"
    ))
    .unwrap();
    let issuer = |name: &str| {
        decode_signed_token(fixture["tokens"][name].as_str().unwrap())
            .unwrap()
            .payload["iss"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let key = issuer("es");
    let device = issuer("write");
    let controller = issuer("controller");
    let short = issuer("shortWrite");
    for (i, did) in [
        key.as_str(),
        device.as_str(),
        controller.as_str(),
        "did:peer:4",
        "did:peer:4x",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(is_key_did(did), i == 0);
        assert_eq!(assert_key_did(did).is_ok(), i == 0);
        assert_eq!(is_device_did(did), i == 1);
        assert_eq!(assert_device_did(did).is_ok(), i == 1);
        assert_eq!(is_controller_did(did), i == 2);
        assert_eq!(assert_controller_did(did).is_ok(), i == 2);
        assert!(!is_short_device_did(did));
    }
    assert!(is_short_device_did(&short));
    assert!(is_peer_did(&device));
    assert!(!is_peer_did(&key));
    assert!(!is_peer_did(&controller));
    let (alg, public) = did_key::decode(&key).unwrap();
    assert_eq!(
        format!(
            "did:key:{}",
            encode_public_key(KeyAlgorithm::Signature(alg), &public).unwrap()
        ),
        key
    );
}
