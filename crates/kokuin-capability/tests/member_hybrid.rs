use kokuin_capability::{ChainOptions, check_delegation_chain};
use kokuin_controller::ControllerResolver;
use kokuin_token::{
    DIDMethodResolver, MemberQuery, MethodError, PayloadType, ResolveIssuerHeader, ResolvedMember,
    ResolvedSigningKey, VerifyOptions, verify_token,
};
use serde_json::Value;

struct MemberResolver {
    controller: ControllerResolver,
    did: String,
}
impl DIDMethodResolver for MemberResolver {
    fn method(&self) -> &str {
        "kokuin"
    }
    fn resolve(
        &self,
        did: &str,
        header: &ResolveIssuerHeader,
    ) -> Result<ResolvedSigningKey, MethodError> {
        self.controller.resolve(did, header)
    }
    fn resolve_member(
        &self,
        subject: &str,
        member: &MemberQuery,
    ) -> Option<Result<ResolvedMember, MethodError>> {
        self.controller.resolve_member(
            subject,
            &MemberQuery {
                did: self.did.clone(),
                ..member.clone()
            },
        )
    }
}

#[test]
fn shared_member_grants() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/fixtures/member-hybrid.json"
    ))
    .unwrap();
    let log = fixture["log"].clone();
    let resolver = MemberResolver {
        controller: ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone())))),
        did: fixture["memberDID"].as_str().unwrap().to_owned(),
    };
    let methods: &[&dyn kokuin_token::DIDMethodResolver] = &[&resolver];
    for case in fixture["grants"].as_array().unwrap() {
        let verified = verify_token(
            case["token"].as_str().unwrap(),
            PayloadType::MemberGrant,
            &VerifyOptions {
                at_time: Some(1_800_000_000.0),
                ..VerifyOptions::default()
            },
        );
        let accepted = match verified {
            Ok(token) => check_delegation_chain(
                &Value::Object(token.payload),
                &[],
                &ChainOptions {
                    methods,
                    ..ChainOptions::new(1_800_000_000.0)
                },
            )
            .is_ok(),
            Err(_) => false,
        };
        assert_eq!(
            accepted,
            case["accepted"].as_bool().unwrap(),
            "{}",
            case["alg"]
        );
    }
}
