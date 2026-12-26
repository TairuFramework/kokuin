# @kokuin/jwe

## 0.9.3

### Patch Changes

- `decryptToken` throws `Invalid JWE header` for a header that is not a JSON object. `unwrapEnvelope` throws `Invalid envelope payload` for an encrypted payload that is not a JSON object. The payload of a `jwe-in-jws` envelope can be nested up to 128 levels deep: `wrapEnvelope` and `unwrapEnvelope` throw `Invalid envelope payload` for a deeper one. The errors for an unsupported algorithm or encryption carry fixed messages.

## 0.9.2

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.1

### Patch Changes

- Member keys are read only from canonical long-form documents, as token issuers already were. The in-memory DID cache stores and returns copies, the key denial cache keeps only valid identifiers, and signed envelopes always carry the sender's long form.

- Require an explicit payload type for verification and enforce device signing relationships. Recheck cached token objects when their payload type changes, use authority keys for capability grants and revocations, and classify record operations and signed JWE wrappers at their verification entry points.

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

## 0.7.2

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.1

### Patch Changes

- Forward optional `yield: false` through signed envelope wrapping and unwrapping. Preserve default yielding, signed content, and verification checks.

## 0.7.0

### Minor Changes

- Pass crypto through UnwrapOptions for signed-envelope verification, including both nested JWE/JWS modes. Default reverification is strict. Wrapping retains identity-owned signing.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/token@0.7.0

## 0.1.1

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.6.0

## 0.1.0

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.5.0
