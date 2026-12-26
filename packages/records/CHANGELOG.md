# @kokuin/records

## 0.9.7

### Patch Changes

- `recordSignerKey` returns `null` when the header of an operation is not a JSON object. A record claim nested deeper than 128 levels is refused like any other malformed claim, and `signRecordOp` throws `RecordOpSigningError` for it.

## 0.9.6

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

## 0.9.5

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.4

### Patch Changes

- Require an explicit payload type for verification and enforce device signing relationships. Recheck cached token objects when their payload type changes, use authority keys for capability grants and revocations, and classify record operations and signed JWE wrappers at their verification entry points.

## 0.9.3

### Patch Changes

- Add the blake3Digest, blake3B64U and blake3B32 digest helpers to @kokuin/crypto and use them in records and vault.

## 0.9.2

### Patch Changes

- Use @sozai/cache for bounded LRU caches.

## 0.9.1

### Patch Changes

- Allow controller-signed record operations with ML-DSA-65-Ed25519. Require EdDSA for other issuers while preserving envelope and key resolution rules.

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

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

## 0.7.4

### Patch Changes

- Remove the unused internal memo reset helpers.

## 0.7.3

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.2

### Patch Changes

- Disable cooperative verification and capability-hook yields inside transactions opened by record apply; preserve preflight and ambient transaction policies.

- Forward optional `yield: false` through record signing, verification, apply, and visibility helpers. Preserve default yielding, signed content, and verification checks.

## 0.7.1

### Patch Changes

- RecordDependency.satisfiedBy may be asynchronous, so a dependency can bind to a record digest.

## 0.7.0

### Minor Changes

- Await claim and payload digests, payload matching, range helpers and requester reconciliation. Pass crypto alongside method registries in flat params objects. VerifiedRecordOp now requires authenticated contentDigest for synchronous comparisons.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/token@0.7.0

## 0.2.0

### Minor Changes

- Fewer store reads and signature verifications in record apply, reads and visibility, and independent work run together. New restrictions:

  - **Type hooks must not write record decisions.** `applyRecordChunk` reads every decision a chunk consults, each record's own and its dependencies', in one batched read under the chunk's locks, and keeps that view updated with its own writes. A hook that writes decisions directly is not seen by the rest of the chunk.
  - **`RecordStoreAdapter.get` must accept concurrent calls**, including on an adapter bound to a transaction. Without `getMany`, `getRecordDecisions` and apply issue several `get` calls at once.
  - **`resolveController` and visibility hooks must accept concurrent calls.** Apply resolves a chunk's controller DIDs at once before its locks. `filterVisibleRecords` runs the `visibleTo` hooks, and the context's resolvers and store, for all its records at once. At most 16 such calls run at once (`CONCURRENCY_LIMIT`), as for the `get` fallback in `getRecordDecisions`, so a large page cannot fill a connection pool. Errors still surface as the first failure in record order. `lockKeys`, `precheck` and the other type hooks are still called one at a time.

  Changes:

  - `applyRecordChunk` no longer reads the store once per record and dependency. Dependency checks and the new optional `RecordAuthorizeContext.decision` reader use the chunk's view. Each record's `dependencies` hook runs once per chunk.
  - `getRecordDecisions` runs its `get` fallback concurrently for stores without `getMany`. Every read settles, then the first failure in key order is thrown. The result map is unchanged.
  - `verifyRecordOp` keeps a bounded, process-wide memo of verified ops (`RECORD_OP_MEMO_SIZE`, least recently used evicted first), keyed by op kind and op hash. Only self-certifying issuers (`did:key`, `did:peer:4` with no registry entry for the method) are kept, and only successes. Every caller gets its own copy.
  - New `createRecordVerifier` verifies each distinct token once for its lifetime, whatever the issuer. `applyRecordChunk` uses one before taking its locks and a fresh one inside its transaction, so a key removal committed before the locks is seen.
  - `filterVisibleRecords` lists key holdings once per call, checks each holding at most once, and reads each key version once. A holding's stored row and its dependencies are read in one batch.
  - Apply verifies the signatures of a chunk's records together, after their clock and type checks; prechecks still run in record order.
  - `signRecordOp` calls each `SigningIdentity` object one at a time, in call order, so a hardware or prompting signer never sees overlapping calls. The queue is per object: two objects for one key are not serialised against each other. `signToken` must settle, since a call that never settles holds every later call for that object.
