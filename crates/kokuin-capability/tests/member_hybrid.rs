use kokuin_capability::{
    ChainOptions, MEMBER_GRANT_PAST_LEASE, MEMBER_GRANT_TOO_LONG, check_delegation_chain,
};
use kokuin_controller::ControllerResolver;
use kokuin_token::{
    DIDMethodResolver, KeyPurpose, MemberQuery, MethodError, ResolveIssuerHeader, ResolvedMember,
    ResolvedSigningKey, VerifyOptions, verify_token,
};
use serde_json::Value;

struct MemberResolver {
    controller: ControllerResolver,
    did: String,
    lease: Option<u64>,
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
        let mut resolved = self.controller.resolve_member(
            subject,
            &MemberQuery {
                did: self.did.clone(),
                ..member.clone()
            },
        )?;
        if let (Ok(member), Some(lease)) = (&mut resolved, self.lease) {
            member.lease = lease;
        }
        Some(resolved)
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
        lease: None,
        did: fixture["memberDID"].as_str().unwrap().to_owned(),
    };
    let methods: &[&dyn kokuin_token::DIDMethodResolver] = &[&resolver];
    for case in fixture["grants"].as_array().unwrap() {
        let verified = verify_token(
            case["token"].as_str().unwrap(),
            KeyPurpose::Authority,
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

#[test]
fn a_member_without_an_end_can_grant_up_to_31_days() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/fixtures/member-hybrid.json"
    ))
    .unwrap();
    let member = |lease| {
        let log = fixture["log"].clone();
        MemberResolver {
            controller: ControllerResolver::new(Box::new(move |_| Ok(Some(log.clone())))),
            did: fixture["memberDID"].as_str().unwrap().to_owned(),
            lease: Some(lease),
        }
    };
    let now = 1_800_000_000.0;
    let check = |payload: &Value, lease| {
        let options = ChainOptions {
            methods: &[&member(lease)],
            max_member_grant_lifetime: 2_678_400.0,
            ..ChainOptions::new(now)
        };
        check_delegation_chain(payload, &[], &options)
    };
    let grant = fixture["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["accepted"] == true)
        .unwrap();
    let token = verify_token(
        grant["token"].as_str().unwrap(),
        KeyPurpose::Authority,
        &VerifyOptions {
            at_time: Some(now),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    let mut payload = Value::Object(token.payload);
    let issued = payload["iat"].as_f64().unwrap();
    payload["exp"] = Value::from(issued + 2_678_400.0);
    check(&payload, 253_402_300_799).unwrap();
    let error = check(&payload, 1_802_592_000).unwrap_err();
    assert!(error.message().starts_with(MEMBER_GRANT_PAST_LEASE));
    payload["exp"] = Value::from(issued + 2_678_401.0);
    let error = check(&payload, 253_402_300_799).unwrap_err();
    assert!(error.message().starts_with(MEMBER_GRANT_TOO_LONG));
}
