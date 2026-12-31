# @kokuin/store-controller

## 0.9.4

### Patch Changes

- Call `withSpan`, `withSyncSpan`, `withKeyLock` and `withKeyLocks` with one parameters object, as the new `@sozai/otel` and `@hozon/db` require.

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

- Refuse unknown fields in controller logs, signed events and rotation snapshot members at log admission. Align TypeScript and Rust malformed-log failures before copying or digesting stored values, including trusted epoch evidence and legacy stored chains. Preserve valid wire values and their digests.

- Add protectControllerLog(provider, did) to permanently refuse unreadable logs for a DID across all store APIs of that database, including scopes, transactions and savepoints. Reads and locked merges throw UnreadableControllerLogError without retaining stored content. Other DIDs and databases keep the default replacement behaviour.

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

## 0.7.1

### Patch Changes

- Accept optional Unix-second `atTime` values for signed revocations and delegation revocation time checks.

  Accept optional Unix-second `atTime` for capability creation parent verification and expiry checks.

  Accept caller write times for controller observations and merges, delegation arbitration, and revocation persistence.

## 0.7.0

### Minor Changes

- Align exported controller contracts with asynchronous verification. Await authoritativeLog before returning its log from merge callbacks. Configure crypto on controller operations, rather than the SQL store.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/controller@0.7.0

## 0.4.1

### Patch Changes

- Add `getForUpdate` for controller log reads that hold merge's DID lock through the host transaction, including absent DIDs. Add `markObserved` to refresh observation time without rewriting the stored log or signalling a content change. Observation refreshes join host transactions and do nothing for unknown DIDs.

## 0.4.0

### Minor Changes

- Breaking: `createControllerStore(db, adapter, context)` takes the hozon store context. `merge` holds the key lock `('controller_logs', [did])`, so two merges for one DID on the same transaction no longer lose an update.

  Requires `@hozon/db` ^0.5.0 and `@hozon/adapter` ^0.2.1.

## 0.3.0

### Minor Changes

- Align with the breaking @hozon/db 0.4.0 and @hozon/adapter 0.2.0 releases.

- Updated dependencies:
  - @hozon/adapter@0.2.0
  - @hozon/db@0.4.0

## 0.2.0

### Minor Changes

- Controller logs are stored as `{ chain, events }` (breaking). `set` is removed; `merge(did, update)` reads and writes in one store transaction, atomic per DID (Postgres locks the row and reruns `update` after a lost first-insert race). Rows written in the old bare-array shape are read back as that chain with no epoch events. A legacy row whose chain holds a non-reset `rot` decodes but no longer folds (every rotate now carries a snapshot), so the resolver treats it as no memory: anti-truncation restarts from the next accepted log for those DIDs. A merge whose update hands back the stored log unchanged writes nothing, and a row that does not parse as JSON reads as no memory instead of throwing. Requires `@hozon/db` `^0.3.0` (was `^0.2.3`).

### Patch Changes

- Updated dependencies:
  - @kokuin/controller@0.2.0
