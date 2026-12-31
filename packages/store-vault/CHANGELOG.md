# @kokuin/store-vault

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

## 0.7.4

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

## 0.7.3

### Patch Changes

- Derive signing, verification, record hooks and persistence yield policy from coordinator-owned transaction handles. Preserve base-provider and caller-owned transaction scheduling.

- Forward optional `yield: false` through replicated record stores and vault coordinators. Preserve default yielding, signed content, and verification checks.

## 0.7.2

### Patch Changes

- Retain unverifiable entry and prior tombstone copies in candidate reads so repair callers can stay pending without hiding other candidates. Keep decision reads and stored-row integrity checks fail-closed.

## 0.7.1

### Patch Changes

- Accept Uint8Arrays from other realms in snapshot clones.

## 0.7.0

### Minor Changes

- Pass crypto through records and coordinator parameters. Conflicting nested providers now reject before work. Evidence carries authenticated contentDigest, and payload, metadata and projection checks await validation before persistence.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/records@0.7.0
  - @kokuin/vault@0.7.0

## 0.2.5

### Patch Changes

- Support provider-scoped verification methods to prevent resolver deadlocks in vault transactions.

## 0.2.4

### Patch Changes

- Prevent vault record reads from deadlocking when issuer resolvers query the same SQLite provider.

## 0.2.3

### Patch Changes

- Add `VaultStoreAPI.listKeyOwners(keyID)`, the key counterpart of `listEntryOwners`: it returns the owner DIDs holding a live key row with that ID, in local and replicated mode, in deterministic order, joining the caller's transaction. Results are candidates only; callers verify each one against the key ID and run their own authority checks.

## 0.2.2

### Patch Changes

- Rotation and fork repair no longer fail with `VaultNotFound` when a retained wrapping is addressed to another device's DID and also needs a secret factor, which the rotator cannot verify without that device's private key. By default `rotate` throws the new `VaultSecretUnverifiable` (with `wrappingID`, `recipientDID` and `factorKinds`) and `repairFork` returns `pending` with `reason: 'secret-unverifiable'`, both without writing. `RotateKeyParams.trustUnverifiableSecrets` opts in to re-wrapping such wrappings with the supplied secret inputs unverified; every secret the rotator can verify is still verified, exclusions and revocations still apply, and a missing input still refuses. A wrong trusted secret locks that recipient out of later versions until it recovers.

## 0.2.1

### Patch Changes

- `repairFork` no longer rotates only because a `preserve` reissue instruction supplies fresh `consumer` evidence. When the repair is otherwise not needed it returns `not-needed` without writing; when it is needed, the evidence is signed into that entry's reissued output. `contentHLC` overrides and the other reissue actions keep their behaviour.

## 0.2.0

### Minor Changes

- Add coordinator capabilities for consumers that keep their own authority policy:

  - `refreshEntry` re-encrypts a stored entry at the current key version while preserving its authenticated content intent and public metadata, under entry, key and branch preconditions. It never inserts or resurrects an entry.
  - `refreshWrapping` re-signs an existing live wrapping with newer evidence, keeping its ID, ciphertext, descriptors and recipient, without opening the key. It returns the accepted signed copy.
  - `rotate({ sourceVersion })` rotates from a named older, openable version when current-version material is incomplete. Permanent revocations and exclusions still apply; a rotation that would retain no wrappings is refused.
  - An optional `authorizeEquivalentBranch` port lets `readEntry` decrypt an entry on a losing branch when the consumer explicitly approves the authenticated branches. Without it, `VaultSupersededBranch` is unchanged.

  Rotation now authenticates every supplied secret against the wrapping it recreates, so a wrong PIN can no longer silently change a retained PIN wrapping.

## 0.1.1

### Patch Changes

- Accept optional current-call `consumer` evidence on every coordinator mutation that signs records: `grant`, `rotate` and `repairFork` (key, branch, retained wrapping and revocation records), `setKeyState`, `deleteKey`, `addFactor`, `removeFactor`, the entry update methods, `deleteEntry` and `reKeyEntry`. Leaving it unset keeps the previous behaviour (inherit the prior record's evidence, else `null`); `null` clears it. Supplied evidence passes consumer metadata validation and authority before any write. `reendorse` keeps exact stored claims.

## 0.1.0

### Patch Changes

- Updated dependencies:
  - @kokuin/records@0.2.0
