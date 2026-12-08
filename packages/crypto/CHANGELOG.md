# @kokuin/crypto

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
