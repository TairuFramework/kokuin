# @kokuin/capability

## 0.9.5

### Patch Changes

- `decodeSignedToken` checks the header and the registered claims `iss`, `sub`, `aud`, `cap`, `exp`, `nbf` and `iat`. A token whose header or claims are malformed throws `INVALID_TOKEN`. Other claims keep the type `unknown`.

  `verifyToken` throws `INVALID_TOKEN` for a header, payload or signature that cannot be decoded, for a key ID that is not a string, and for an unsigned payload that is not an object. Claims of a wrong shape still throw `ValidationError`, whose `value` is now undefined.

  `assertTimeClaimsValid` throws `INVALID_TOKEN` when `exp` or `nbf` is present and not a number.

  `decodePeer4` reports a document that is not JSON as `did:peer:4 doc is not valid JSON`.

## 0.9.4

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

## 0.9.3

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.2

### Patch Changes

- Require an explicit payload type for verification and enforce device signing relationships. Recheck cached token objects when their payload type changes, use authority keys for capability grants and revocations, and classify record operations and signed JWE wrappers at their verification entry points.

- Allow callers to omit the long-form issuer document from self-rooted capabilities; verifiers must resolve the short-form issuer.

## 0.9.1

### Patch Changes

- Refuse a token whose header `alg` differs from the algorithm of the resolved issuer key. `did:key` and `did:peer:4` accept EdDSA and ES256 keys only.

## 0.9.0

### Minor Changes

- Remove classical key agreement descriptors, identities, derivation and JWE encryption. Use X-Wing KEM identities and HPKE JWE encryption; signing identities no longer provide agreement.

  Keep FullIdentity and createFullIdentity as signing-only APIs, including their parameter type and type guard.

  Use X-Wing agreement seeds and KEM identities across Ledger, keystores, vault factors, stored vault coordinators and controller conformance checks.

  Reject unavailable DID KEM keys with typed vault errors and reject malformed encapsulations as tampering.

  Expose Noble X-Wing key derivation, encapsulation and decapsulation on both native and Node backends.

  Export controller-derived X-Wing agreement seeds from the deterministic HD keystore with Ledger-compatible validation and a shared AgreementSeedSource capability. Remove the controller test dependency on deterministic to keep the package graph acyclic.

  Refuse deterministic keystore access to controller derivation ancestors and authority, agreement and recovery subtrees through key entries and signing identities, including numeric keyIDs 0 and 1 and custom base paths. Share agreement index validation with the Ledger provider.

  Resolve long-form peer4 recipients from their embedded document before registered methods, preserving registry precedence for did:key and short-form peer4 recipients.

  Validate canonical peer4 long forms and resolve short forms through stored documents with explicit missing-document errors.

  Support peer4 documents up to the 4 KB document limit with bounded base58btc encoding and decoding in TypeScript and Rust.

  Accelerate base58btc conversion with large radix chunks in TypeScript and Rust, preserving existing encodings and limits.

  Export the maximum peer4 long-form DID length derived from the default document size and share its encoded document calculation with the decoder.

  Sign peer4 record operations with short-form issuers and preserve missing-document errors while memoising successful verification.

  Add an optional transactional copy persistence participant for stored and removed vault record copies, including replacement and pruning.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.9.0

## 0.7.6

### Patch Changes

- Always embed long-form did:peer:4 issuers in capability grants so persisted grants verify without a DID cache.

## 0.7.5

### Patch Changes

- Export capabilityDigest and CAPABILITY_DIGEST_PATTERN for naming capability records by the lowercase hexadecimal BLAKE3 digest of token UTF-8 bytes.

## 0.7.4

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

## 0.7.3

### Patch Changes

- Refuse malformed claims that the checks used to read loosely. Each is a behaviour change: a token that passed before may now be refused.

  - A time claim (`exp`, `nbf`, `iat`) that is present, not `null` and not a finite number is refused with `Invalid token: <claim> must be a finite number`, instead of being coerced by the comparison (`"abc"` read as `NaN` and never expired, `"100"` as `100`).
  - The child-within-parent expiry check refuses the same way when the parent's or the child's `exp` is malformed. It runs when a capability is created (`createCapability`) and in device capability policy checks, as well as along a delegation chain.
  - The revocation checker refuses a token whose `jti` is present and not a string, instead of looking it up under a coerced key.
  - The revocation checker refuses a token whose `iss` is not a string, before the backend is asked.
  - A permission whose `act` or `res` is not a string or an array of strings matches nothing. A payload with no `act` or `res` no longer passes under a `*` parent, and a self-issued grant such as `act: ['*', 5]` no longer grants anything.
  - A `cap` link that is not a compact token string is refused with `Unsupported token` when the delegation walk reaches it, in `checkCapability` and `checkDelegationChain`. A decoded token object (for example `JSON.parse(JSON.stringify(signedToken))`) used to pass, because `verifyToken` accepts one.

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.2

### Patch Changes

- Accept optional Unix-second `atTime` values for signed revocations and delegation revocation time checks.

  Accept optional Unix-second `atTime` for capability creation parent verification and expiry checks.

  Accept caller write times for controller observations and merges, delegation arbitration, and revocation persistence.

## 0.7.1

### Patch Changes

- Forward optional `yield: false` through revocation record creation. Preserve default yielding, signed content, and verification checks.

- Add an optional `yield: false` policy to capability and delegation-chain verification, forwarding it through every verified chain link. Forward the policy to verification hooks and revocation record verification, and support it during capability creation for parent verification and signing. Default yielding behaviour is unchanged.

## 0.7.0

### Minor Changes

- Add crypto to capability, delegation-chain and revocation options. Forward providers through parent and historic revocation verification. Default reverification rejects crafted ZIP-215-only signatures.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  `createCapability` takes `{ signer, payload, header?, crypto? }`.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/token@0.7.0

## 0.5.2

### Patch Changes

- Reject revoked peer:4 capability audiences regardless of long or short DID spelling. Return raw and canonical deny entries from controller resolvers and compare audience denials canonically, including third-party raw sets.

## 0.5.0

### Minor Changes

- The capability-authorised `did:kokuin:` revoke is removed (breaking): `createControllerCapabilityVerifier`, `assertRevokeCapabilityAudience`, the `CapabilityAuthorisation` / `ControllerCapabilityVerifier` / `ControllerCapabilityVerifierParams` types and the `REVOKE_*` reason constants are gone. Management authority now lives in the `did:kokuin:` log as management members (`@kokuin/controller`). `audienceConfirmation` stays.

  Grants issued by `did:kokuin:` management members: a capability whose `iss` is a member of its `did:kokuin:` `sub` and that carries `mbr: { add, g }` is now a chain root, accepted by `checkCapability` and `checkDelegationChain` through `assertMemberRoot`. The issuer must be an effective member under that incarnation and the log's current generation, carry exactly the pinned key (a `did:key` or a long-form `did:peer:4`; a short form is refused), and the grant must satisfy `exp <= lease` and `exp - iat <= maxMemberGrantLifetime` (new `DelegationChainOptions` field, default `DEFAULT_MEMBER_GRANT_LIFETIME`, 12 hours). New reasons `MEMBER_GRANT_NO_RESOLVER`, `MEMBER_GRANT_NOT_MEMBER`, `MEMBER_GRANT_KEY_MISMATCH`, `MEMBER_GRANT_PAST_LEASE`, `MEMBER_GRANT_NO_IAT`, `MEMBER_GRANT_TOO_LONG`; new `MemberClaim` type and `CapabilityPayload.mbr`. `createCapability` takes `member` to mint one (requires `exp` and `iat`, `exp >= iat`). Pass a fresh `resolver.frozen()` in `methods` per verification. The audience deny-set check moved to its own module with no public API change (`AUDIENCE_REVOKED` and `DENY_SET_UNAVAILABLE` are exported as before); a non-subject root without `mbr` now fails with `issuer should be subject` before the deny set is read.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.6.0

## 0.4.1

### Patch Changes

- Export TokenRevokedError, isTokenRevokedError and RevocationClaims. createRevocationChecker now treats a record whose payload is not an object, or whose iss is not a string, as no evidence rather than failing. A record now revokes only when its payload has rev: true and names the checked jti: a genuine revocation of another jti, or any other token its issuer signed, filed under this jti is no evidence, on the verified path and the denied-key path alike

## 0.4.0

### Minor Changes

- BREAKING: `RevocationBackend.get(jti)` is now `get(jti, issuer)`, and `createRevocationChecker` passes the token's normalized issuer. `createMemoryRevocationBackend` now keys records by `(issuer, jti)`: keyed by `jti` alone, any identity could sign a record for a revoked capability's `jti` and overwrite the issuer's own, silently undoing the revocation. Third-party backends must scope their lookup by issuer too.

## 0.3.1

### Patch Changes

- Reject delegated capabilities whose expiry exceeds their parent's expiry or is absent when the parent has an expiry. Apply the same attenuation when minting and verifying every capability link, while preserving unbounded parents and invocation behaviour.

## 0.3.0

### Minor Changes

- Add createControllerCapabilityVerifier for authorising did:kokuin: revocations, enforcing historic mint and the profile deny set. Cap delegation-chain depth and require exp on device capabilities. Split the package into focused modules (types, patterns, time, token, delegation); the public API is unchanged through the barrel.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.5.0

## 0.2.2

### Patch Changes

- **BREAKING:** a `did:peer:4` identity now embeds its long form in `iss` whenever the signed payload
  names no single string audience, where it previously emitted the short form. Pass
  `embedLongForm: false` to keep the short form on a broadcast path whose recipients are known to
  hold the document already.

  A short-form `did:peer:4` is a hash of the DID document and cannot be resolved without it, and the
  first-contact policy that embeds the long form was keyed on `payload.aud` — so an audience-less
  token was unverifiable by any recipient that had not already cached the signer's document.
  Revocation records and rotation assertions are both audience-less.

  **BREAKING:** the `@sozai/codec` range moves to `^0.4.0`, which rejects non-canonical base64 by
  default. The spare bits in a base64 tail chunk must now be zero, so 16 distinct base64url strings
  no longer decode to the same 64-byte Ed25519 signature. `verifyToken`, `decryptToken` and the
  re-exported `decodePrivateKey` now throw `Invalid base64 encoding` / `Invalid base64url encoding`
  on inputs they used to accept. Every encoder in this stack emits canonical output, so anything
  round-tripped through `@kokuin/token` is unaffected. Padding is untouched: padded and unpadded
  spellings both still decode.

  `@kokuin/capability`: `createRevocationRecord`'s output is an audience-less payload, so a
  `did:peer:4` grantor's revocation records now carry the long-form `iss` embed and verify against a
  backend that has never seen the signer — with no source change in `@kokuin/capability` itself.

  Also hardened, with no API change: `verifyToken` re-binds an already-verified token's payload to
  its signed bytes rather than trusting object identity, and oversized DID documents are rejected
  before serialization — both on resolution and in `createInMemoryDIDCache().set`.

- Updated dependencies:
  - @kokuin/token@0.4.0

## 0.2.1

### Patch Changes

- Updated dependencies [84ecdaa]
  - @kokuin/token@0.3.0

## 0.2.0

### Minor Changes

- bcfb386: Harden the capability/token authorization model:
  - Reject permission prefix escalation in `hasPartsMatch` — a grant more specific than the request no longer authorizes the broader request, and there is no implicit descent (use a trailing `*`).
  - Enforce the `authentication` relationship when an explicit `kid` is present, so a key listed only under `assertionMethod` cannot sign tokens.
  - Add an `audience` option to `verifyToken` that validates the invocation token's `aud` (and rejects unsigned/`alg:none` tokens when set).
  - Sign revocation records so only a token's own issuer can revoke it; the checker re-verifies the record signature on use.

  BREAKING: `RevocationBackend.isRevoked(jti)` is replaced by `get(jti)`, and `RevocationRecord` is now a signed token (`SignedToken<RevocationClaims>`) rather than a plain object.

### Patch Changes

- 1ecca02: Harden token verification against unsigned tokens, nullish input, and base58 decode denial of service:
  - `verifyToken` now rejects `alg:none` tokens unless the caller passes `allowUnsigned: true`, and validates `exp` / `nbf` on the unsigned path when it does. Without the option its return type narrows to `VerifiedToken`, so a consumer cannot reach an unverified payload without an explicit opt-in.
  - `isSignedToken`, `isUnsignedToken` and `isVerifiedToken` accept `unknown` and return `false` for nullish input instead of throwing `TypeError`.
  - Bound every attacker-controlled base58 input before it reaches `@scure/base`'s O(n²) decode/encode, on all paths reachable before signature verification:
    - `did:peer:4` long form (`decodePeer4`): the default `maxDocSize` drops from 64 KiB to 4 KiB, the encoded pre-check uses the real base58 expansion ratio rather than an arbitrary `2x`, and the previously unbounded hash segment is capped.
    - `did:key` (`getSignatureInfo`): the payload is length-checked before decoding — it was decoded in full before any size check, reachable from `verifyToken` via the `iss` claim ahead of the signature check.
    - `did:peer:4` short form via a `resolver`: the resolver-returned document is size-bounded before it is re-encoded, and each `publicKeyMultibase` is length-checked before decoding.

  BREAKING: `verifyToken` rejects `alg:none` tokens by default; pass `allowUnsigned: true` to restore the old behavior. Its return type is now `VerifiedToken<Payload>` rather than `Token<Payload>` unless `allowUnsigned` is set. The default `did:peer:4` document size limit is 4 KiB, down from 64 KiB.

- Updated dependencies [bcfb386]
- Updated dependencies [1ecca02]
  - @kokuin/token@0.2.0
