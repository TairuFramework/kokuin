# @kokuin/token

## 0.9.8

### Patch Changes

- Add `withControllerIdentity` for a single operation and clear temporary private keys after controller derivation, signing, and decapsulation, including when a provider fails. Multi-key token identities also clear temporary decapsulation keys. Crypto providers must not keep or cache the private keys they receive or the `secretKey` they return. A controller identity remains usable after its caller clears the `Buffer` that it was made from. Refused derivation input, mismatched keys, ended identities, malformed epoch events and wrong signature counts now throw `ControllerErrors` with their own reasons.

## 0.9.7

### Patch Changes

- `MalformedDocumentError` is a coded error with the reason `MALFORMED_DOCUMENT` (`KK02`).

  Breaking: its `reason` is now `MALFORMED_DOCUMENT`. The previous value, such as `method-count`, is in `detail` and `data.detail`, and stays the message. The type `MalformedDocumentReason` is renamed to `MalformedDocumentDetail`.

- Read the time of the device flow from the runtime, and derive the identity keys in parallel.

- Call `withSpan`, `withSyncSpan`, `withKeyLock` and `withKeyLocks` with one parameters object, as the new `@sozai/otel` and `@hozon/db` require.

## 0.9.6

### Patch Changes

- `decodeSignedToken` checks the header and the registered claims `iss`, `sub`, `aud`, `cap`, `exp`, `nbf` and `iat`. A token whose header or claims are malformed throws `INVALID_TOKEN`. Other claims keep the type `unknown`.

  `verifyToken` throws `INVALID_TOKEN` for a header, payload or signature that cannot be decoded, for a key ID that is not a string, and for an unsigned payload that is not an object. Claims of a wrong shape still throw `ValidationError`, whose `value` is now undefined.

  `assertTimeClaimsValid` throws `INVALID_TOKEN` when `exp` or `nbf` is present and not a number.

  `decodePeer4` reports a document that is not JSON as `did:peer:4 doc is not valid JSON`.

## 0.9.5

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

## 0.9.4

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.3

### Patch Changes

- Speed up base58 decoding with a precomputed digit table, balanced BigInt construction and unsigned 32-bit byte extraction. Avoid BigInt hexadecimal conversion on Hermes while preserving encodings, limits and invalid-character errors.

- Member keys are read only from canonical long-form documents, as token issuers already were. The in-memory DID cache stores and returns copies, the key denial cache keeps only valid identifiers, and signed envelopes always carry the sender's long form.

- Preserve the exact validated signing input when stringifying signed tokens, including noncanonical JSON encodings. Reject token objects whose content no longer matches their signing input.

- Require three-key peer device documents with separate Ed25519 write, composite authority and X-Wing agreement keys. Add device identity creation and relationship-specific key lookup, and raise the document and derived base58 limits from measured hybrid documents.

  Recognize signing identities by id, algorithm and signToken without requiring a top-level public key, while own single-key identities still require both public and private keys.

- Export a dedicated key relationship error and preserve it through issuer resolution.

- Require an explicit payload type for verification and enforce device signing relationships. Recheck cached token objects when their payload type changes, use authority keys for capability grants and revocations, and classify record operations and signed JWE wrappers at their verification entry points.

- Reuse successful canonical validation for an exact did:peer:4 long form while its decoded document remains cached.

## 0.9.2

### Patch Changes

- Use @sozai/cache for bounded LRU caches.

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

## 0.8.2

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

## 0.8.1

### Patch Changes

- Remove the unused internal memo reset helpers.

## 0.8.0

### Minor Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

## 0.7.1

### Patch Changes

- Add a per-call `yield: false` option to token signing and verification to skip cooperative yields within caller-managed transactions. Default yielding behaviour is unchanged.

## 0.7.0

### Minor Changes

- Pass crypto through identity and verification options. Identities capture signing providers and verification caches isolate policies. Default reverification rejects crafted ZIP-215-only signatures without a historical rescan or version gate.

  Coalesce concurrent cold token verifications per provider across algorithms into verifyBatch calls. Preserve single verification calls for lone misses and success-only provider-isolated memoisation.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/otel@0.7.0

## 0.6.3

### Patch Changes

- The default EdDSA and ES256 verifiers remember positive results: a signature already verified over byte-equal message bytes, under the same algorithm and public key, is answered without re-running the curve math. Process-wide LRU of 8192 entries; messages over 16 KiB are never remembered; failures and thrown errors are never remembered. A verifier passed through the `verifiers` option is called as given, every time.

- Cooperative yields: the default verifiers await `maybeYield()` from `@sozai/async` before the curve math on a memo miss (a hit stays synchronous and never yields), and both `signToken` implementations await it before `ed25519.sign`, so a run of signs or verifies lets timers, I/O and rendering in between. Default verifiers returned by `getVerifier` now answer a miss with a promise. Caller-supplied `verifiers` are called as given, without a yield. Adds a dependency on `@sozai/async` ^0.4.2.

## 0.6.2

### Patch Changes

- `DIDMethodResolver` gains optional `resolveMemberHistoric`.

## 0.6.1

### Patch Changes

- Requires `@sozai/otel` `^0.4.0` (was `^0.3.4`), for OpenTelemetry SDK v3.

## 0.6.0

### Minor Changes

- Management member resolution: `DIDMethodResolver` gains an optional `resolveMember(subject, { did, add, gen })` answering `{ key, lease }` for a member of a subject's management tier (its absence fails closed), with the `MemberQuery` and `ResolvedMember` types; `signingKeysOf(did)` reads the signing keys a `did:key` or long-form `did:peer:4` carries in its identifier. Additive: no existing signature changes, but resolver wrappers must forward `resolveMember` like every other optional member.

## 0.5.1

### Patch Changes

- Add decodeSignedToken, which decodes a compact signed token into its header, payload and signature without verifying it

## 0.5.0

### Minor Changes

- Split the JWE implementation into the new @kokuin/jwe package. Add the DIDMethodResolver interface and method registry so tokens can be issued and verified for resolver-backed methods such as did:kokuin:, and resolve did:peer:4 issuers from a cache or resolver. resolveIssuer and resolveIssuerWithDoc now take a single params object.

- Add createKeyAgreementIdentityForDID: a DID-bound X25519 key-agreement identity that runs ECDH directly on a raw X25519 scalar (not a Montgomery-converted Ed25519 key), for did:kokuin: controllers whose agreement keypair is independent of the signing key.

## 0.4.0

### Minor Changes

- New `deriveSharedSecret(did)` performs X25519 key agreement with a recipient DID directly, without
  building a JWE to carry a secret the recipient could have derived.

  It generates the ephemeral key pair internally and returns `{ sharedSecret, ephemeralPublicKey }`.
  The recipient recovers the identical bytes with the existing `identity.agreeKey(ephemeralPublicKey)`.

  ```ts
  const { sharedSecret, ephemeralPublicKey } = deriveSharedSecret(recipientDID)
  // recipient, unchanged API:
  const recovered = await identity.agreeKey(ephemeralPublicKey)
  ```

  `sharedSecret` is the raw ECDH output, not a key — it is not uniformly random, so run it through a
  KDF with your own domain separation before use.

  Recipient DIDs are resolved exactly as `createTokenEncrypter` already resolves them, with the same
  errors: a `did:peer:4` short form is refused, as is a long form publishing no usable X25519
  `keyAgreement` entry, as is any non-EdDSA `did:key`.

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

## 0.3.0

### Minor Changes

- 84ecdaa: Faceted KeyStore/KeyEntry contract, reconciled across every backend.

  **Breaking.** `KeyEntry` no longer has `setAsync`/`removeAsync` — they move to a new
  `MutableKeyEntry`, so derived (HD) and identity-only (ledger) backends stop "conforming" by
  throwing and no-op'ing. The free `provideFullIdentity`/`provideFullIdentityAsync` functions are
  replaced by a `provideIdentity(keyID)` method on each store (the `IdentityProvider` contract),
  with a `provideIdentitySync` twin where the substrate allows it.

  Every store's `open()` / constructor and every `KeyEntry` constructor now takes a **single
  params object** rather than positional arguments — `NodeKeyStore.open({ service, lockPath })`,
  `ElectronKeyStore.open({ name, allowInsecureStorage, lockPath })`,
  `BrowserKeyStore.open({ name })` — matching the shape `deterministic` already used
  (`HDKeyStore.fromSeed`/`fromMnemonic` keep their name-paired positional primary).
  - **token**: adds the `MutableKeyEntry` / `KeyStore` / `IdentityProvider` contract. The
    framework-agnostic conformance suite every backend runs lives in the private
    `@kokuin/keystore-conformance` package (not published — it is test-only). Fixes `did:peer:4`
    identities being unencryptable-to (`createTokenEncrypter` threw `Invalid DID format` for every
    peer:4 recipient, so the `keyAgreement` key published in the doc was unreachable), and
    `did:key` identities from `createIdentity` being unable to decrypt.
  - **browser**: no longer mints ES256. Holds a non-extractable Ed25519 signing key plus the
    X25519 agreement key derived from it, yielding a `FullIdentity` with a `did:key` EdDSA DID.
    Existing ES256 records keep working, signing-only, via `provideSigningIdentity`; they are
    never silently re-keyed. Requires Chrome 137+, Firefox 130+, or Safari 17+ — it hard-errors
    rather than falling back, because a fallback would mint a different DID for the same keyID.
    The X25519 agreement key is stored as raw bytes rather than a non-extractable `CryptoKey`,
    because WebKit cannot persist an X25519 `CryptoKey` in IndexedDB
    (https://bugs.webkit.org/show_bug.cgi?id=312279) — without this, Safari minted a new identity
    on every reload. The signing key stays non-extractable. This is a tracked interim workaround.
  - **node**, **electron**: `PrivateKeyType` is `Uint8Array` in both (electron was base64
    `string`). Both gain an opt-in `lockPath` that closes the cross-process race on a fresh
    keyID: two processes both generate a key, and without the lock the result is unsafe — silent
    key loss on backends that upsert (Linux/libsecret), or a thrown duplicate-item error on macOS
    Keychain. `lockPath` (via `@sozai/lock`) serializes the create so both converge on one key.
    Electron also gains the prototype-pollution guard it lacked.
  - **expo**: `ExpoKeyStore` becomes a class with a cached `entry()` and a `provideAsync` lock.
    Its `entry()` no longer takes an undeclared second argument — options move to construction.
  - **deterministic**: `entry(x).keyID` now returns `x` rather than the derivation path (exposed
    separately as `path`). Non-hardened derivation paths throw.

## 0.2.0

### Minor Changes

- bcfb386: Harden the capability/token authorization model:
  - Reject permission prefix escalation in `hasPartsMatch` — a grant more specific than the request no longer authorizes the broader request, and there is no implicit descent (use a trailing `*`).
  - Enforce the `authentication` relationship when an explicit `kid` is present, so a key listed only under `assertionMethod` cannot sign tokens.
  - Add an `audience` option to `verifyToken` that validates the invocation token's `aud` (and rejects unsigned/`alg:none` tokens when set).
  - Sign revocation records so only a token's own issuer can revoke it; the checker re-verifies the record signature on use.

  BREAKING: `RevocationBackend.isRevoked(jti)` is replaced by `get(jti)`, and `RevocationRecord` is now a signed token (`SignedToken<RevocationClaims>`) rather than a plain object.

- 1ecca02: Harden token verification against unsigned tokens, nullish input, and base58 decode denial of service:
  - `verifyToken` now rejects `alg:none` tokens unless the caller passes `allowUnsigned: true`, and validates `exp` / `nbf` on the unsigned path when it does. Without the option its return type narrows to `VerifiedToken`, so a consumer cannot reach an unverified payload without an explicit opt-in.
  - `isSignedToken`, `isUnsignedToken` and `isVerifiedToken` accept `unknown` and return `false` for nullish input instead of throwing `TypeError`.
  - Bound every attacker-controlled base58 input before it reaches `@scure/base`'s O(n²) decode/encode, on all paths reachable before signature verification:
    - `did:peer:4` long form (`decodePeer4`): the default `maxDocSize` drops from 64 KiB to 4 KiB, the encoded pre-check uses the real base58 expansion ratio rather than an arbitrary `2x`, and the previously unbounded hash segment is capped.
    - `did:key` (`getSignatureInfo`): the payload is length-checked before decoding — it was decoded in full before any size check, reachable from `verifyToken` via the `iss` claim ahead of the signature check.
    - `did:peer:4` short form via a `resolver`: the resolver-returned document is size-bounded before it is re-encoded, and each `publicKeyMultibase` is length-checked before decoding.

  BREAKING: `verifyToken` rejects `alg:none` tokens by default; pass `allowUnsigned: true` to restore the old behavior. Its return type is now `VerifiedToken<Payload>` rather than `Token<Payload>` unless `allowUnsigned` is set. The default `did:peer:4` document size limit is 4 KiB, down from 64 KiB.
