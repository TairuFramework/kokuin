# @kokuin/crypto

## 0.9.6

### Patch Changes

- Read the time of the device flow from the runtime, and derive the identity keys in parallel.

## 0.9.5

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.4

### Patch Changes

- Add deterministic ML-DSA-65-Ed25519 key derivation from a 32-byte seed (HKDF-SHA256), with an optional compositeDeriveKeyPair provider operation in the Node and native providers.

## 0.9.3

### Patch Changes

- Add the blake3Digest, blake3B64U and blake3B32 digest helpers to @kokuin/crypto and use them in records and vault.

## 0.9.2

### Patch Changes

- Use @sozai/cache for bounded LRU caches.

## 0.9.1

### Patch Changes

- Add the composite ML-DSA-65 and Ed25519 signature algorithm of RFC 10073 (`ML-DSA-65-Ed25519`) to every provider, with shared conformance cases. The native module ABI is now 2: rebuild the native binaries together with the JavaScript packages.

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

## 0.7.3

### Patch Changes

- Add optional X-Wing key derivation, deterministic encapsulation and decapsulation provider methods with exported parameter and result types.

## 0.7.2

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

## 0.7.1

### Patch Changes

- Accept Uint8Arrays from other realms in byte guards, and export the shared `assertUnsharedBytes` guard.

## 0.7.0

### Minor Changes

- Use flat params objects for provider sign, signBatch, verify, blake3 and blake3Batch. Preserve behaviour and update migration references.

### Patch Changes

- Cache strict Ed25519 public-key validation by encoded bytes in a bounded 256-entry cache. Preserve small-order and torsion-free checks for public keys and every signature point.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.
