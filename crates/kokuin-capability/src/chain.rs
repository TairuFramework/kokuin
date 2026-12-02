//! The delegation chain and capability check: `src/delegation.ts`.

use kokuin_token::{
    DIDCache, DIDMethodResolver, DIDResolver, VerifiedToken, VerifyOptions, verify_token,
};
use serde_json::{Map, Value};

use crate::audience::assert_audience_not_revoked;
use crate::js::{defined, same_did};
use crate::member::assert_member_root;
use crate::time::{assert_non_expired, assert_time_claims, assert_valid_issued_at, time_claim};
use crate::{CapabilityError, Permission, has_permission};

/// Maximum delegation links an offline verifier walks.
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 4;

/// The revocation hook run on every verified link (TS `verifyToken` option).
pub trait RevocationCheck {
    /// Refuse `token` (whose compact form is `raw`) when its issuer revoked it.
    fn check(&self, token: &VerifiedToken, raw: &str) -> Result<(), CapabilityError>;
}

/// What a chain is checked against (TS `DelegationChainOptions`).
#[derive(Clone, Copy)]
pub struct ChainOptions<'a> {
    /// The reference time for every time claim, in unix seconds.
    pub at_time: f64,
    /// The most links walked.
    pub max_depth: usize,
    /// The longest `exp - iat` a member-issued grant may span, in seconds.
    pub max_member_grant_lifetime: f64,
    /// DID methods (`did:kokuin:`): issuer keys, deny sets and members. Pass one frozen view.
    pub methods: &'a [&'a dyn DIDMethodResolver],
    /// Resolves did:peer:4 short forms.
    pub resolver: Option<&'a dyn DIDResolver>,
    /// did:peer:4 documents, read before the resolver.
    pub cache: Option<&'a dyn DIDCache>,
    /// Run on every verified link.
    pub revocation: Option<&'a dyn RevocationCheck>,
}

impl<'a> ChainOptions<'a> {
    /// The TS defaults at `at_time`: no registry, resolver, cache or revocation hook.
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
    CapabilityError::invalid(format!(
        "Invalid capability: delegation chain exceeds maximum depth of {max_depth}"
    ))
}

/// `assertExpiryWithinParent`: a parent with `exp` bounds its child's.
fn assert_expiry_within_parent(parent: &Value, child: &Value) -> Result<(), CapabilityError> {
    let parent_exp = time_claim(parent, "exp")?;
    let child_exp = time_claim(child, "exp")?;
    if let Some(parent_exp) = parent_exp
        && child_exp.is_none_or(|child_exp| child_exp > parent_exp)
    {
        return Err(CapabilityError::invalid(
            "Invalid capability: child expiry exceeds parent capability",
        ));
    }
    Ok(())
}

/// `assertValidDelegation`: `to` is issued by `from`'s audience, for its subject, within its grant,
/// and `from` is live.
fn assert_valid_delegation(from: &Value, to: &Value, at_time: f64) -> Result<(), CapabilityError> {
    if !same_did(to.get("iss"), from.get("aud")) {
        return Err(CapabilityError::invalid(
            "Invalid capability: audience mismatch",
        ));
    }
    if !same_did(to.get("sub"), from.get("sub")) {
        return Err(CapabilityError::invalid(
            "Invalid capability: subject mismatch",
        ));
    }
    assert_non_expired(from, at_time)?;
    assert_valid_issued_at(from, at_time)?;
    // A side without a well-formed grant matches nothing, so the delegation fails closed.
    let granted = match (Permission::from_value(from), Permission::from_value(to)) {
        (Ok(granted), Ok(expected)) => has_permission(&granted, &expected),
        _ => false,
    };
    if !granted {
        return Err(CapabilityError::invalid(
            "Invalid capability: permission mismatch",
        ));
    }
    Ok(())
}

/// `assertCapabilityToken`: string `iss`, `aud` and `sub`, and a grant.
fn assert_capability_token(payload: &Value) -> Result<(), CapabilityError> {
    let strings = ["iss", "aud", "sub"]
        .iter()
        .all(|key| payload.get(*key).is_some_and(Value::is_string));
    if !strings || Permission::from_value(payload).is_err() {
        return Err(CapabilityError::invalid("Invalid token: not a capability"));
    }
    Ok(())
}

/// Verify one link against the keys its issuer held at some point (`historic`): a capability is a
/// past-minted artefact, so a routine key rotation must not invalidate it. Then the capability
/// shape, then the revocation hook.
fn verify_link(token: &str, options: &ChainOptions) -> Result<Value, CapabilityError> {
    let verified = verify_token(
        token,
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

/// The links of a `cap` claim, as received. A missing or `null` head is no capability. Any other
/// link that is not a string, a decoded token object included, is refused with `Unsupported token`
/// only when the walk reaches it (see `verify_entry`).
fn links(cap: &Value) -> Result<&[Value], CapabilityError> {
    let entries = match cap {
        Value::Array(entries) => entries.as_slice(),
        single => std::slice::from_ref(single),
    };
    match entries.first() {
        None | Some(Value::Null) => Err(CapabilityError::invalid("Invalid payload: no capability")),
        Some(_) => Ok(entries),
    }
}

/// A delegation link: a compact token string, or a received value that may not be one.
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

/// Verify a link. Only a compact token string is a link: any other value, a decoded token object
/// included, is refused as `Unsupported token`. TS `@kokuin/capability` refuses it the same way
/// before `verifyToken`, which would accept a token object.
fn verify_entry(link: &impl Link, options: &ChainOptions) -> Result<Value, CapabilityError> {
    let token = link
        .token()
        .ok_or_else(|| CapabilityError::invalid("Unsupported token"))?;
    verify_link(token, options)
}

/// Check every link of `capabilities` (leaf first) above `payload`, down to a root issued by the
/// subject or by one of its management members.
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
                return Err(CapabilityError::invalid(
                    "Invalid capability: issuer should be subject",
                ));
            }
            return assert_member_root(
                payload,
                options.at_time,
                options.max_member_grant_lifetime,
                options.methods,
            );
        }
        assert_audience_not_revoked(payload, options.methods)?;
        return assert_time_claims(payload, options.at_time);
    };

    // Every link passes through here as `payload`, so this covers each audience above the one
    // `check_capability` was handed. After the depth bound: a deny set may fold a log.
    assert_audience_not_revoked(payload, options.methods)?;

    let next = verify_entry(head, options)?;
    assert_valid_delegation(&next, payload, options.at_time)?;
    assert_expiry_within_parent(&next, payload)?;
    walk(&next, tail, options)
}

/// The grant a payload makes on its own behalf: a capability presented directly carries one, an
/// invocation does not.
fn presented_grant(payload: &Value) -> Option<Permission> {
    Permission::from_value(payload).ok()
}

fn not_granted() -> CapabilityError {
    CapabilityError::invalid("Invalid capability: permission not granted")
}

/// Check that `payload` authorises `permission`. `payload` is an invocation, whose authority is
/// its `cap` chain, or a capability presented directly, held to its own grant, time claims and
/// audience as well as its chain. A payload issued by its subject, or a member-issued grant with no
/// `cap`, is a root; the caller verified its signature.
pub fn check_capability(
    permission: &Permission,
    payload: &Value,
    options: &ChainOptions,
) -> Result<(), CapabilityError> {
    if defined(payload, "sub").is_none() {
        return Err(CapabilityError::invalid("Invalid payload: no subject"));
    }
    let time = options.at_time;

    if same_did(payload.get("iss"), payload.get("sub")) {
        assert_time_claims(payload, time)?;
        // This arm never reaches `check_delegation_chain`, so it checks its own audience.
        assert_audience_not_revoked(payload, options.methods)?;
        if defined(payload, "act").is_none() || defined(payload, "res").is_none() {
            return Err(CapabilityError::invalid(
                "Invalid payload: missing act or res for self-issued token",
            ));
        }
        // A grant that is not strings matches nothing, so the request fails closed.
        let granted = Permission::from_value(payload)
            .is_ok_and(|granted| has_permission(&granted, permission));
        return if granted { Ok(()) } else { Err(not_granted()) };
    }

    if defined(payload, "cap").is_none() && defined(payload, "mbr").is_some() {
        let Some(grant) = presented_grant(payload) else {
            return Err(CapabilityError::invalid(
                "Invalid payload: missing act or res for member-issued token",
            ));
        };
        if !has_permission(&grant, permission) {
            return Err(not_granted());
        }
        return assert_member_root(
            payload,
            time,
            options.max_member_grant_lifetime,
            options.methods,
        );
    }

    // Checked before anything is resolved: a request outside the presented grant is refused
    // whatever its ancestors say. Its time claims are checked nowhere else.
    let grant = presented_grant(payload);
    if let Some(grant) = &grant {
        if !has_permission(grant, permission) {
            return Err(not_granted());
        }
        assert_time_claims(payload, time)?;
    }

    let Some(cap) = defined(payload, "cap") else {
        return Err(CapabilityError::invalid("Invalid payload: no capability"));
    };
    let chain = links(cap)?;
    // `head` counts against the bound here, since the walk below applies it to the rest.
    if chain.len() > options.max_depth {
        return Err(invalid_depth(options.max_depth));
    }
    let (head, tail) = chain
        .split_first()
        .ok_or_else(|| CapabilityError::invalid("Invalid payload: no capability"))?;
    let capability = verify_entry(head, options)?;

    // The presented capability's audience is the actual holder, which the walk never reaches.
    if grant.is_some() {
        assert_audience_not_revoked(payload, options.methods)?;
    }

    // Against its own grant when it has one: request within grant, grant within parent.
    match grant {
        Some(_) => {
            assert_valid_delegation(&capability, payload, time)?;
            assert_expiry_within_parent(&capability, payload)?;
        }
        None => assert_valid_delegation(&capability, &invocation(payload, permission), time)?,
    }
    walk(&capability, tail, options)
}

/// `{ ...payload, ...permission }`: an invocation's claims, its request as the grant.
fn invocation(payload: &Value, permission: &Permission) -> Value {
    let mut claims = payload.as_object().cloned().unwrap_or_else(Map::new);
    claims.insert("act".into(), permission.act.clone().into());
    claims.insert("res".into(), permission.res.clone().into());
    Value::Object(claims)
}
