# @kokuin/controller-conformance

## 0.9.4

### Patch Changes

- Register the epoch merge and management member tests without waiting in `describe`. A failing setup now fails each of these tests, also in runners that do not wait for `describe`.

## 0.9.3

### Patch Changes

- Carry each member document once per controller generation. Later snapshots must use the short DID. Rotations with members or removed members now require the folded prior state.

## 0.9.2

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.1

### Patch Changes

- Controllers publish composite ML-DSA-65 and Ed25519 signing keys only, one key per event. Logs with Ed25519 controller keys are refused, and the same seed gives a new controller DID. Device and member keys stay Ed25519.

  Key names and key denials are now the digest of the encoded key. `keyFromTarget` is removed: use `keyTarget` and `isKeyTarget`. A rotation that denies a key its own state still commits to is refused. A controller-signed token without a `kid` is refused.

  `createRotate` refuses a prior event, seed or profile that does not match the log.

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

## 0.1.1

### Patch Changes

- Ship the LICENSE file and repository metadata, and build before publish.

## 0.1.1

### Patch Changes

- Ship the LICENSE file and repository metadata, and build before publish.
