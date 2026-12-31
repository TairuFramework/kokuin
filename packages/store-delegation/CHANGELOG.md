# @kokuin/store-delegation

## 0.9.5

### Patch Changes

- Call `withSpan`, `withSyncSpan`, `withKeyLock` and `withKeyLocks` with one parameters object, as the new `@sozai/otel` and `@hozon/db` require.

## 0.9.4

### Patch Changes

- `createDelegationRevocationChecker` reports a capability as revoked when its stored revocation cannot be read. `createDelegationRevocationBackend(store).get` throws `TokenRevokedError` for such a row, and returns `undefined` for a readable record that is not a revocation of the requested `jti`.

  The vault store checks the attributes of an entry and the descriptors of a wrapping when it reads them, and throws `VaultRecordRowError` with the type and ID of a row that cannot be read. The row is kept, and `deleteEntry` of a local coordinator can remove it. `VaultRecordRowError` for unreadable metadata carries the same error as its `cause`.

## 0.9.3

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

## 0.9.2

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.1

### Patch Changes

- Complete the coordinated hybrid device identity upgrade across identity providers, delegation stores and vault callers. Align callers and conformance tests with three-key device documents, explicit payload types and separate write and authority signing keys.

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

## 0.7.5

### Patch Changes

- Add atomic delegation token install and revoke batches with store-owned HLC stamping and injectable wall clocks. Serialize concurrent batches and seed clocks above all stored conflict candidates.

## 0.7.4

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.3

### Patch Changes

- Accept optional Unix-second `atTime` values for signed revocations and delegation revocation time checks.

  Accept optional Unix-second `atTime` for capability creation parent verification and expiry checks.

  Accept caller write times for controller observations and merges, delegation arbitration, and revocation persistence.

## 0.7.2

### Patch Changes

- Add optional SQL-enforced token body byte limits to held-token pages, with an oversized-row indication that preserves the request cursor.

- Add SQL held-token count and byte statistics, plus bounded keyset pages with the same audience, expiry, supersession and grantor-qualified revocation filters as getHeldTokens.

## 0.7.1

### Patch Changes

- Include tokens expiring exactly at the query time in held-token and unrevoked superseded-token lookups, matching token verification.

- Forward per-call yield overrides through delegation revocation checkers and verdicts. Honour record context yield overrides in vault authorization and visibility hooks, retaining construction policies when omitted.

## 0.7.0

### Minor Changes

- Pass crypto through createDelegationRevocationChecker options. The checker captures provider policy and forwards it through tracked revocation backend and resolver wrappers.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/capability@0.7.0
  - @kokuin/token@0.7.0

## 0.3.0

### Minor Changes

- Breaking: `createDelegationStore(db, adapter, context)` takes the hozon store context, and `0-init` is rewritten (primary key `(grantor, audience, resource, jti)`, `superseded` column, partial unique index on the active key; reset the database). A losing or replaced grant is kept as superseded so a delivered JTI stays revocable; active reads filter superseded rows, JTI lookups include them. Arbitration is serialised per logical key, also within one transaction. New `listUnrevokedSupersededTokens`.

  Requires `@hozon/db` ^0.5.0 and `@hozon/adapter` ^0.2.1.

## 0.2.0

### Minor Changes

- Align with the breaking @hozon/db 0.4.0 and @hozon/adapter 0.2.0 releases.

- Updated dependencies:
  - @hozon/adapter@0.2.0
  - @hozon/db@0.4.0

## 0.1.1

### Patch Changes

- Requires `@hozon/db` `^0.3.0` (was `^0.2.3`).

- Updated dependencies:
  - @kokuin/capability@0.5.0
  - @kokuin/token@0.6.0
