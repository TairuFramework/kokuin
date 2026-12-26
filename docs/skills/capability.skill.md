---

name: kokuin:capability
description: Capability & delegation patterns — scoped permissions, delegation chains, and revocation
---

# Kokuin Capabilities & Delegation

## Packages in This Domain

**Capability System**: `@kokuin/capability` (built on `@kokuin/token`)

## Key Patterns

### Pattern 1: Create a Root Capability

A root capability is self-issued — the signer DID equals the subject DID. No parent is required.

```typescript
import { createCapability } from '@kokuin/capability'
import { randomIdentity, stringifyToken } from '@kokuin/token'

// Root identity that controls a resource
const rootIdentity = randomIdentity()

// Delegate identity that will receive the capability
const delegateIdentity = randomIdentity()

// Issue a root capability — signer === sub, so no parentCapability needed
const rootCap = await createCapability({
  signer: rootIdentity,
  payload: {
    sub: rootIdentity.id, // self-issued: signer is the subject
    aud: delegateIdentity.id, // who may use this capability
    act: 'read', // allowed action (or Array<string>)
    res: 'docs/*', // allowed resource pattern
    exp: Math.floor(Date.now() / 1000) + 3600, // expires in 1 hour
  },
})

// Stringify before passing to another party or as parentCapability
const rootCapStr = stringifyToken(rootCap)
```

**Key points**:
- `act` and `res` follow `/`-separated path patterns; a trailing `*` is the only wildcard form (`docs/*` is valid; `docs/*/edit` is not). A component may hold letters, digits, `_ - . : #` — `#` because a resource may be a key fragment (`#<key>`)
- `sub` is the resource owner (root DID); `aud` is who may present or re-delegate this capability
- `exp` is recommended — capabilities without expiry must be revoked explicitly

### Pattern 2: Delegate a Capability

A delegated capability narrows (or equals) the `act`/`res` of the parent. The signer must be the `aud` of the parent; `parentCapability` is required.

```typescript
import { createCapability } from '@kokuin/capability'
import type { CreateCapabilityOptions } from '@kokuin/capability'
import { stringifyToken } from '@kokuin/token'

// `delegateIdentity` is the aud of rootCap, so it can re-delegate
const consumerIdentity = randomIdentity()

const delegatedCap = await createCapability({
  signer: delegateIdentity,
  payload: {
    sub: rootIdentity.id, // same subject as root (resource owner)
    aud: consumerIdentity.id, // narrowed audience
    act: 'read', // must be a subset of rootCap's act
    res: 'docs/report', // narrowed from 'docs/*'
    exp: Math.floor(Date.now() / 1000) + 1800,
  },
  ...{ parentCapability: rootCapStr } satisfies CreateCapabilityOptions,
})

const delegatedCapStr = stringifyToken(delegatedCap)
```

**Key points**:
- `parentCapability` must be a **stringified** `CapabilityToken` (use `stringifyToken` from `@kokuin/token`)
- The delegated `act`/`res` must not exceed the parent's — `createCapability` throws if it does
- `sub` must match the parent's `sub` across the entire chain
- Omit `header` when no custom JWT header fields are needed

### Pattern 3: Check a Capability

Use `checkCapability` as the top-level entry point. It verifies that a signed payload grants a requested permission, following the `cap` delegation chain back to a self-issued or member-issued root (Pattern 3b).

```typescript
import { checkCapability, checkDelegationChain } from '@kokuin/capability'
import type { Permission, DelegationChainOptions } from '@kokuin/capability'

// The permission the consumer is requesting
const requested: Permission = { act: 'read', res: 'docs/report' }

// `consumerPayload` is the SignedPayload from the consumer's token;
// it must include `cap` pointing to the delegation chain.
await checkCapability({ permission: requested, payload: consumerPayload })
// Resolves → permission granted
// Throws   → denied (expired, chain broken, permission exceeded, etc.)

// Lower-level: validate a chain array directly
await checkDelegationChain({ payload: consumerPayload, capabilities: [delegatedCapStr, rootCapStr], ...({
  maxDepth: 5,
} satisfies DelegationChainOptions) })
```

**Key points**:
- `checkCapability` handles both self-issued tokens (no chain) and delegated tokens (reads `payload.cap`)
- `checkDelegationChain` takes the `capabilities` array explicitly — head is the immediate parent, tail leads toward the root
- `DEFAULT_MAX_DELEGATION_DEPTH` is 4; override via `maxDepth`
- `assertNonExpired` and `assertValidIssuedAt` are called automatically on every link

### Pattern 3b: Grants Issued by a Management Member

A `did:kokuin:` profile's management members (peers its log admits by a root add, each pinning one Ed25519 key with a lease) mint edge grants for the profile without its root key: `sub` is the profile, `iss` the member, and `mbr: { add, g }` names the membership.

```typescript
import { checkCapability, createCapability } from '@kokuin/capability'

const now = Math.floor(Date.now() / 1000)
const grant = await createCapability({
  signer: memberIdentity, // a did:key, or the LONG form of a did:peer:4
  payload: { sub: profileDID, aud: agentDID, act: 'read', res: 'docs/*', iat: now, exp: now + 3600 },
  member: { add: memberAddDigest, g: head.gen },
})

// Verifier: one frozen view of the controller resolver per verification.
await checkCapability({ permission: requested, payload: invocationPayload, methods: [controllerResolver.frozen()] })
```

**Key points**:
- `member` writes `mbr: { add, g }` — the digest of the add event that admitted the issuer, and the log generation. `createCapability` requires numeric `exp` and `iat` with `exp >= iat` and a well-formed claim (exactly `add` and `g`); it does not ask the log
- Verification (`assertMemberRoot`, run by `checkCapability` and `checkDelegationChain` for a root with `mbr` and `iss !== sub`), in order: well-formed `mbr` (`MEMBER_GRANT_NOT_MEMBER`); the subject's method has `resolveMember` (`MEMBER_GRANT_NO_RESOLVER`); the issuer is an effective member under that incarnation and the current generation (`MEMBER_GRANT_NOT_MEMBER`, original error as `cause` — removed, denied, reset, saturated and unresolvable all land here); `iss` carries exactly the pinned key (`MEMBER_GRANT_KEY_MISMATCH`); `exp <= lease` (`MEMBER_GRANT_PAST_LEASE`); `iat` present (`MEMBER_GRANT_NO_IAT`); `exp - iat <= maxMemberGrantLifetime` (`MEMBER_GRANT_TOO_LONG`); then time claims and the audience deny set. Match reasons with `startsWith`
- **Bounded at mint**: a grant past the issuer's lease, or longer than `maxMemberGrantLifetime` (default `DEFAULT_MEMBER_GRANT_LIFETIME`, 43200 s = 12 h, set per verification in `DelegationChainOptions`), is refused, not trimmed. The lifetime bounds how late an offline verifier learns an edge holder was revoked; the lease bounds a stolen member that verifier never sees removed
- A reset kills every member grant of the old generation, carried members' included: `g` must equal the log's current generation
- **Pass `resolver.frozen()`, fresh per verification**, never the live resolver: membership, lease and every audience denial must come from one state of the log. One frozen view folds the log once for the whole chain
- **Direct path**: `checkCapability({ permission, payload: grantPayload })` with a member grant as the payload trusts the caller to have verified its signature, exactly like the `iss === sub` arm. Inside a `cap` chain the walk verifies each link before asking about membership
- A member grant is a chain root with the profile's own power over resources, and no management power: membership comes only from a root add in the log

### Pattern 4: Revocation

Wire a `RevocationBackend` into `DelegationChainOptions.verifyToken` using `createRevocationChecker`. The hook is called for every capability in the `cap` chain after its signature is verified; throwing rejects the chain.

```typescript
import {
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  checkCapability,
} from '@kokuin/capability'
import type {
  RevocationBackend,
  RevocationOptions,
  RevocationRecord,
  VerifyTokenHook,
} from '@kokuin/capability'

// How records get resolved. Supply whatever the issuers in your deployment need:
//   methods  — for a DID whose keys are not recoverable from the identifier (`did:kokuin:`)
//   resolver — for a short-form `did:peer:4` (a long-form one carries its own document)
//   cache    — reuses a document seen on long-form first contact
// A record this cannot resolve now *denies* the capability, so a missing input is a hard
// failure rather than a silent pass. Omit all three only when every issuer is a `did:key`
// or a long-form `did:peer:4`.
const resolution = {
  methods: [controllerResolver],
  resolver: peer4Resolver,
  cache: didCache,
} satisfies RevocationOptions

// In-memory backend — suitable for single-process use; does not survive restarts
const backend: RevocationBackend = createMemoryRevocationBackend(resolution)

// Wrap it as a VerifyTokenHook — same options, the checker re-verifies independently on use
const revocationHook: VerifyTokenHook = createRevocationChecker({ backend, ...resolution })

// To revoke a token by its jti:
// `jtiToRevoke` is the `jti` claim of the token being revoked (from its payload)
const record: RevocationRecord = await createRevocationRecord({ signer: revokerIdentity, jti: jtiToRevoke })
await backend.add(record)

// Check with revocation enabled — any revoked capability in the chain causes rejection.
// The same resolution inputs are needed here: chain verification resolves each link's issuer
// itself, and does so *before* the hook runs. Passing only `verifyToken` would throw on the
// first `did:kokuin:` link and never reach the revocation check at all.
const requested: Permission = { act: 'read', res: 'docs/report' }
await checkCapability({ permission: requested, payload: consumerPayload, ...resolution, verifyToken: revocationHook })
```

**Key points**:
- `createRevocationRecord({ signer, jti })` is `async` and returns `Promise<RevocationRecord>` — always `await` it before calling `backend.add`
- `VerifyTokenHook` signature: `({ token, raw }: VerifyTokenHookParams) => void | Promise<void>` — throw to reject
- `createMemoryRevocationBackend` is backed by an in-memory `Map` keyed by `(issuer, jti)`; for persistence, implement `RevocationBackend` (`add` + `get({ jti, issuer })`). The checker passes the token's normalized issuer, and a backend **must** scope records by it — keyed by `jti` alone, anyone can sign a record for a revoked `jti` that displaces the issuer's and undoes the revocation
- Revocation plugs in via `DelegationChainOptions.verifyToken` and applies to every capability in the `cap` chain — but **not** to the invocation payload you pass as the `payload` field passed to `checkCapability`. A self-issued token with an empty chain is never passed to the hook, so its own `jti` is never revocation-checked; revoke the capability it rests on, or check the leaf yourself
- `DelegationChainOptions` carries `methods` / `resolver` / `cache` too, and uses them to verify each link before the hook runs. Pass them there as well as to the checker — omitting them fails the chain before revocation is ever consulted
- `createMemoryRevocationBackend` accepts `RevocationOptions`. `createRevocationChecker` takes `{ backend, ...RevocationOptions }` (`{ methods?, resolver?, cache? }`) — the same three resolution inputs `DelegationChainOptions` carries. Each verifies independently, so pass the same options to both
- **The checker fails closed on an unresolvable issuer.** When the record's `iss` matches the token's but cannot be resolved to a key, it throws `UnresolvableIssuerError` (re-exported from `@kokuin/capability`, with an `isUnresolvableIssuerError()` guard) rather than treating the token as un-revoked — "I could not check" is not evidence of non-revocation. A record with an invalid signature, or one naming a _different_ issuer, is still ignored: neither could revoke this token anyway
- "Unresolvable" includes a resolver that throws, one that returns nothing, and one whose answer is unusable — an oversized document, or a document that does not hash to the DID requested. A broken or lying resolver must not be able to suppress a revocation by reading as "not revoked"
- Because of that, omitting a resolution input turns every affected capability with a stored revocation record into a hard verification failure — it does not silently pass
- **A second, independent revocation path exists for `did:kokuin:` subjects, and it needs no hook.** `checkCapability` / `checkDelegationChain` reject any capability whose `aud` is in the deny set its `sub` publishes in its controller log — every link in the chain, not only the leaf. The rejection is `Invalid capability: audience is revoked by the subject: <aud>` (`AUDIENCE_REVOKED`). It reads `DIDMethodResolver.resolveDenySet` off the `methods` registry you already pass for resolution, so there is nothing extra to wire _at the call site_; it is evaluated against the log's current head, never against a position the capability names. **Omitting `methods` entirely is now refused rather than silently skipped** — `Invalid capability: no resolver for the subject, so its deny set cannot be checked: <sub>` (`DENY_SET_UNAVAILABLE`) — unless the subject's identifier carries its own keys (`did:key`, `did:peer`), which have no deny set to miss. The old silence was justified by "a subject that needs a registry could not have been resolved either", which holds for a chain and not for the `iss === sub` arm, where the caller verified the payload themselves. There is one more thing to get right, and it is not at the call site: **`resolveDenySet` is optional on `DIDMethodResolver`, and a registry entry that omits it disables the rule silently** rather than having nothing to enforce. `createControllerResolver` implements it, so the shipped path is covered — but a hand-written entry, and in particular a _wrapper_ around a real resolver that forwards `resolve` and stops there (caching, metrics, tracing), type-checks with the member missing and turns every denial into a pass. If you write or wrap a `DIDMethodResolver` for a method that can revoke, forward `resolveDenySet` with it — and forward `resolveHistoric` too, for the same reason in the other direction: every capability and revocation record this package verifies is checked with `historic: true`, and an entry that omits the member is _refused_ rather than answered from `resolve`, so a wrapper missing it makes every capability unverifiable. `jti` revocation records and the deny set answer different questions — "this grant" versus "this peer" — and both apply
- **A third question the same deny set answers: "this signing key".** `historic: true` is what lets an already-issued capability survive the subject's routine rotation, and the price is that a leaked, since-rotated authority key would otherwise go on minting _fresh_ capabilities that verify. The remedy is an explicit revoke naming the key (`keyTarget(key)` in `@kokuin/controller` — `#<the multibase key exactly as it appears in `k`>`), after which `verifyToken` refuses it under both `resolve` and `resolveHistoric`, and every capability it ever signed stops verifying. It needs nothing here: the rejection comes out of `verifyToken` on whichever chain link the key signed, as `Controller <did> kid names a key the controller has revoked: #<key>`. Those `#`-prefixed entries share the set `resolveDenySet` answers with, and cannot be mistaken for a DID — so **match against the set, never enumerate it**
- **Revoking a key does not un-revoke what that key's revocation records had revoked.** A `jti` revocation record is an artefact signed by a key, so denying the key stops the record verifying — and the checker's general rule is to _ignore_ a record it cannot verify, which would have made the remedy for a compromise silently resurrect every capability that key had revoked. The checker therefore separates two cases that look identical at the point of failure. A record naming a key the log **never published** is a forgery and is still ignored: anyone can mint one for any `jti`, and honouring it is the plant-a-record denial of service the rule exists to stop. A record naming a key the log **published and has since denied** is honoured, and revokes as it always did — producing it required the private half of a key the DID itself published, so only the issuer or whoever compromised it could have written it, and honouring a revocation can only subtract authority, never grant any. The residual, stated plainly: a thief holding the leaked key can plant revocations for `jti`s they know, and those survive the owner's remedy — bounded harm next to the owner's own revocations lapsing the moment they act. Both directions are pinned by `packages/capability/test/zzown-key-denial-check.test.ts`

## Persisting delegations and revocations (`@kokuin/store-delegation`)

A Hozon-backed store for delegation tokens and revocations, with a `VerifyTokenHook` over it.

```typescript
import { HozonDB } from '@hozon/db'
import {
  createDelegationRevocationChecker,
  delegationStoreDefinition,
  getDelegationStore,
} from '@kokuin/store-delegation'

const db = new HozonDB({ adapter })
db.register(delegationStoreDefinition)
const store = await getDelegationStore(db)

const verifyToken = createDelegationRevocationChecker({ api: store, methods })
await checkCapability({ permission, payload, methods, verifyToken }) // throws VerifiedRevocationError if revoked
```

**Key points**:
- Every write needs a caller-supplied `hlc` (byte-wise lexicographic order = causal order; fixed-width `<ISO time>:<counter>:<nodeID>`). Local-only consumers may invent increasing stamps; syncing consumers need a real HLC; mixing is unsupported
- `addDelegationToken` / `addRevocation` return an **approximate** changed flag, good for gating emission, never for correctness
- Revocations are keyed `(jti, revoker_did)`: only the capability issuer's row binds. Enforce with `getRevocationByIssuer`; `isRevokedBy` is diagnostic only
- The checker fails closed: a stored revocation that cannot be read counts as revoked, and a store read fault, or a resolver fault for the capability's own issuer, throws instead of reading as "not revoked". A fault resolving some other issuer is ignored, and `IssuerKeyNotFoundError` is an answer, not a fault
- Nothing purges implicitly. Schedule `purgeExpiredRevocations()` and `purgeDeadPendingRevocations()` outside a transaction, and enforce on mint and receive `exp - iat <= MAX_CAP_TTL_SECONDS` and `iat <= now + MAX_REVOCATION_FUTURE_DRIFT_SECONDS`, or a revoked capability can be honoured again

→ Reference: docs/reference/stores.md

## When to Use What

**Use `checkCapability`** when:
- Verifying an incoming request that presents a capability token
- You have a `SignedPayload` and want to confirm it grants a specific `Permission`

**Use `checkDelegationChain`** when:
- You already have the chain array decomposed
- Implementing custom chain validation logic

**Use `createCapability` with `parentCapability`** when:
- A service or agent needs to re-delegate a narrowed subset of its own permissions
- Building multi-hop delegation flows (agent → sub-agent → resource)

**Use `@kokuin/store-delegation`** when:
- Delegation tokens and revocations must persist (SQLite or Postgres via Hozon)
- You want `createDelegationRevocationChecker(params: CreateDelegationRevocationCheckerParams)` as the `verifyToken` hook

**Use `createRevocationChecker`** when:
- Long-lived capabilities need early invalidation without key rotation
- Building audit logs of revoked tokens

→ Reference: docs/reference/capability.md
