use kokuin_token::{
    DIDCache, DIDMethodResolver, DIDResolver, VerifiedToken, VerifyOptions, verify_token,
};
use serde_json::{Map, Value};

use crate::audience::assert_audience_not_revoked;
use crate::js::{defined, same_did};
use crate::member::assert_member_root;
use crate::time::{assert_non_expired, assert_time_claims, assert_valid_issued_at, time_claim};
use crate::{CapabilityError, Permission, has_permission};

pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 4;

pub trait RevocationCheck {
    fn check(&self, token: &VerifiedToken, raw: &str) -> Result<(), CapabilityError>;
}

#[derive(Clone, Copy)]
pub struct ChainOptions<'a> {
    pub at_time: f64,
    pub max_depth: usize,
    pub max_member_grant_lifetime: f64,
    pub methods: &'a [&'a dyn DIDMethodResolver],
    pub resolver: Option<&'a dyn DIDResolver>,
    pub cache: Option<&'a dyn DIDCache>,
    pub revocation: Option<&'a dyn RevocationCheck>,
}

impl<'a> ChainOptions<'a> {
    pub fn new(at_time: f64) -> Self {
        Self {
            at_time,
            max_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            max_member_grant_lifetime: crate::member::DEFAULT_MEMBER_GRANT_LIFETIME,
            methods: &[],
            resolver: None,
            cache: None,
            revocation: None,
        }
    }
}

fn invalid_depth(max_depth: usize) -> CapabilityError {
    CapabilityError::refused(
        crate::error_registry::INVALID_CAPABILITY,
        format!("Invalid capability: delegation chain exceeds maximum depth of {max_depth}"),
    )
}

fn assert_expiry_within_parent(parent: &Value, child: &Value) -> Result<(), CapabilityError> {
    let parent_exp = time_claim(parent, "exp")?;
    let child_exp = time_claim(child, "exp")?;
    if let Some(parent_exp) = parent_exp
        && child_exp.is_none_or(|child_exp| child_exp > parent_exp)
    {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            "Invalid capability: child expiry exceeds parent capability",
        ));
    }
    Ok(())
}

fn assert_valid_delegation(from: &Value, to: &Value, at_time: f64) -> Result<(), CapabilityError> {
    if !same_did(to.get("iss"), from.get("aud")) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            "Invalid capability: audience mismatch",
        ));
    }
    if !same_did(to.get("sub"), from.get("sub")) {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            "Invalid capability: subject mismatch",
        ));
    }
    assert_non_expired(from, at_time)?;
    assert_valid_issued_at(from, at_time)?;
    let granted = match (Permission::from_value(from), Permission::from_value(to)) {
        (Ok(granted), Ok(expected)) => has_permission(&granted, &expected),
        _ => false,
    };
    if !granted {
        return Err(CapabilityError::refused(
            crate::error_registry::INVALID_CAPABILITY,
            "Invalid capability: permission mismatch",
        ));
    }
    Ok(())
}

fn assert_capability_token(payload: &Value) -> Result<(), CapabilityError> {
    let strings = ["iss", "aud", "sub"]
        .iter()
        .all(|key| payload.get(*key).is_some_and(Value::is_string));
    if !strings || Permission::from_value(payload).is_err() {
        return Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_TOKEN,
            "Invalid token: not a capability",
        ));
    }
    Ok(())
}

fn verify_link(token: &str, options: &ChainOptions) -> Result<Value, CapabilityError> {
    let verified = verify_token(
        token,
        kokuin_token::KeyPurpose::Authority,
        &VerifyOptions {
            resolver: options.resolver,
            cache: options.cache,
            methods: options.methods,
            historic: true,
            at_time: Some(options.at_time),
            ..VerifyOptions::default()
        },
    )?;
    let payload = Value::Object(verified.payload.clone());
    assert_capability_token(&payload)?;
    if let Some(revocation) = options.revocation {
        revocation.check(&verified, token)?;
    }
    Ok(payload)
}

fn links(cap: &Value) -> Result<&[Value], CapabilityError> {
    let entries = match cap {
        Value::Array(entries) => entries.as_slice(),
        single => std::slice::from_ref(single),
    };
    match entries.first() {
        None | Some(Value::Null) => Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_PAYLOAD,
            "Invalid payload: no capability",
        )),
        Some(_) => Ok(entries),
    }
}

trait Link {
    fn token(&self) -> Option<&str>;
}

impl Link for String {
    fn token(&self) -> Option<&str> {
        Some(self)
    }
}

impl Link for Value {
    fn token(&self) -> Option<&str> {
        self.as_str()
    }
}

fn verify_entry(link: &impl Link, options: &ChainOptions) -> Result<Value, CapabilityError> {
    let token = link.token().ok_or_else(|| {
        CapabilityError::refused(
            kokuin_token::error_registry::UNSUPPORTED_TOKEN,
            "Unsupported token",
        )
    })?;
    verify_link(token, options)
}

pub fn check_delegation_chain(
    payload: &Value,
    capabilities: &[String],
    options: &ChainOptions,
) -> Result<(), CapabilityError> {
    walk(payload, capabilities, options)
}

fn walk(
    payload: &Value,
    capabilities: &[impl Link],
    options: &ChainOptions,
) -> Result<(), CapabilityError> {
    if capabilities.len() > options.max_depth {
        return Err(invalid_depth(options.max_depth));
    }

    let Some((head, tail)) = capabilities.split_first() else {
        if !same_did(payload.get("iss"), payload.get("sub")) {
            if defined(payload, "mbr").is_none() {
                return Err(CapabilityError::refused(
                    crate::error_registry::INVALID_CAPABILITY,
                    "Invalid capability: issuer should be subject",
                ));
            }
            return assert_member_root(
                payload,
                options.at_time,
                options.max_member_grant_lifetime,
                options,
            );
        }
        assert_audience_not_revoked(payload, options)?;
        return assert_time_claims(payload, options.at_time);
    };

    assert_audience_not_revoked(payload, options)?;

    let next = verify_entry(head, options)?;
    assert_valid_delegation(&next, payload, options.at_time)?;
    assert_expiry_within_parent(&next, payload)?;
    walk(&next, tail, options)
}

fn presented_grant(payload: &Value) -> Option<Permission> {
    Permission::from_value(payload).ok()
}

fn not_granted() -> CapabilityError {
    CapabilityError::refused(
        crate::error_registry::INVALID_CAPABILITY,
        "Invalid capability: permission not granted",
    )
}

pub fn check_capability(
    permission: &Permission,
    payload: &Value,
    options: &ChainOptions,
) -> Result<(), CapabilityError> {
    if defined(payload, "sub").is_none() {
        return Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_PAYLOAD,
            "Invalid payload: no subject",
        ));
    }
    let time = options.at_time;

    if same_did(payload.get("iss"), payload.get("sub")) {
        assert_time_claims(payload, time)?;
        assert_audience_not_revoked(payload, options)?;
        if defined(payload, "act").is_none() || defined(payload, "res").is_none() {
            return Err(CapabilityError::refused(
                kokuin_token::error_registry::INVALID_PAYLOAD,
                "Invalid payload: missing act or res for self-issued token",
            ));
        }
        let granted = Permission::from_value(payload)
            .is_ok_and(|granted| has_permission(&granted, permission));
        return if granted { Ok(()) } else { Err(not_granted()) };
    }

    if defined(payload, "cap").is_none() && defined(payload, "mbr").is_some() {
        let Some(grant) = presented_grant(payload) else {
            return Err(CapabilityError::refused(
                kokuin_token::error_registry::INVALID_PAYLOAD,
                "Invalid payload: missing act or res for member-issued token",
            ));
        };
        if !has_permission(&grant, permission) {
            return Err(not_granted());
        }
        return assert_member_root(payload, time, options.max_member_grant_lifetime, options);
    }

    let grant = presented_grant(payload);
    if let Some(grant) = &grant {
        if !has_permission(grant, permission) {
            return Err(not_granted());
        }
        assert_time_claims(payload, time)?;
    }

    let Some(cap) = defined(payload, "cap") else {
        return Err(CapabilityError::refused(
            kokuin_token::error_registry::INVALID_PAYLOAD,
            "Invalid payload: no capability",
        ));
    };
    let chain = links(cap)?;
    if chain.len() > options.max_depth {
        return Err(invalid_depth(options.max_depth));
    }
    let (head, tail) = chain.split_first().ok_or_else(|| {
        CapabilityError::refused(
            kokuin_token::error_registry::INVALID_PAYLOAD,
            "Invalid payload: no capability",
        )
    })?;
    let capability = verify_entry(head, options)?;

    if grant.is_some() {
        assert_audience_not_revoked(payload, options)?;
    }

    match grant {
        Some(_) => {
            assert_valid_delegation(&capability, payload, time)?;
            assert_expiry_within_parent(&capability, payload)?;
        }
        None => assert_valid_delegation(&capability, &invocation(payload, permission), time)?,
    }
    walk(&capability, tail, options)
}

fn invocation(payload: &Value, permission: &Permission) -> Value {
    let mut claims = payload.as_object().cloned().unwrap_or_else(Map::new);
    claims.insert("act".into(), permission.act.clone().into());
    claims.insert("res".into(), permission.res.clone().into());
    Value::Object(claims)
}
