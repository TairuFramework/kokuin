# @kokuin/crypto-native

## 0.7.2

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

- Update the Rust crates (blake3 1.8.9, curve25519-dalek 5.1.0, napi 3.16.3, napi-derive 3.7.2, napi-build 2.7.0, sha2 0.11.3, zeroize 1.9.2), @napi-rs/cli 3.11.1 and Nitro 0.37.2. The react-native-nitro-modules peer is now 0.37.2.

## 0.7.1

### Patch Changes

- Accept Uint8Arrays from other realms in byte guards.

## 0.7.0

### Minor Changes

- Use flat params objects for provider sign, signBatch, verify, blake3 and blake3Batch. Preserve behaviour and update migration references.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
