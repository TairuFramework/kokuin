# @kokuin/crypto-napi

## 0.7.5

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

- Update the Rust crates (blake3 1.8.9, curve25519-dalek 5.1.0, napi 3.16.3, napi-derive 3.7.2, napi-build 2.7.0, sha2 0.11.3, zeroize 1.9.2), @napi-rs/cli 3.11.1 and Nitro 0.37.2. The react-native-nitro-modules peer is now 0.37.2.

- Updated dependencies:
  - @kokuin/crypto-napi-darwin-arm64@0.7.5
  - @kokuin/crypto-napi-darwin-x64@0.7.5
  - @kokuin/crypto-napi-linux-arm64-gnu@0.7.5
  - @kokuin/crypto-napi-linux-arm64-musl@0.7.5
  - @kokuin/crypto-napi-linux-x64-gnu@0.7.5
  - @kokuin/crypto-napi-linux-x64-musl@0.7.5
  - @kokuin/crypto-napi-win32-arm64-msvc@0.7.5
  - @kokuin/crypto-napi-win32-x64-msvc@0.7.5

## 0.7.4

### Patch Changes

- Accept Uint8Arrays from other realms in byte guards.

- Updated dependencies:
  - @kokuin/crypto-napi-darwin-arm64@0.7.4
  - @kokuin/crypto-napi-darwin-x64@0.7.4
  - @kokuin/crypto-napi-linux-arm64-gnu@0.7.4
  - @kokuin/crypto-napi-linux-arm64-musl@0.7.4
  - @kokuin/crypto-napi-linux-x64-gnu@0.7.4
  - @kokuin/crypto-napi-linux-x64-musl@0.7.4
  - @kokuin/crypto-napi-win32-arm64-msvc@0.7.4
  - @kokuin/crypto-napi-win32-x64-msvc@0.7.4

## 0.7.3

### Patch Changes

- Ship the prebuilt binaries in the platform packages. 0.7.2 published them empty, so `createNapiCrypto` fell back to `nodeCrypto` on every platform. Each platform package now fetches its attested binary in `prepublishOnly`, and publishing fails when it cannot.

- Updated dependencies:
  - @kokuin/crypto-napi-darwin-arm64@0.7.3
  - @kokuin/crypto-napi-darwin-x64@0.7.3
  - @kokuin/crypto-napi-linux-arm64-gnu@0.7.3
  - @kokuin/crypto-napi-linux-arm64-musl@0.7.3
  - @kokuin/crypto-napi-linux-x64-gnu@0.7.3
  - @kokuin/crypto-napi-linux-x64-musl@0.7.3
  - @kokuin/crypto-napi-win32-arm64-msvc@0.7.3
  - @kokuin/crypto-napi-win32-x64-msvc@0.7.3

## 0.7.2

### Patch Changes

- Install prebuilt binaries for linux x64 and arm64 (glibc and musl), macOS x64 and arm64, and Windows x64 and arm64 through `optionalDependencies`. `napiBindingPath()` now returns the installed package's binary when no local `native/` binary exists. Other platforms, and installs that omit optional dependencies, still use `nodeCrypto`.

- Updated dependencies:
  - @kokuin/crypto-napi-darwin-arm64@0.7.2
  - @kokuin/crypto-napi-darwin-x64@0.7.2
  - @kokuin/crypto-napi-linux-arm64-gnu@0.7.2
  - @kokuin/crypto-napi-linux-arm64-musl@0.7.2
  - @kokuin/crypto-napi-linux-x64-gnu@0.7.2
  - @kokuin/crypto-napi-linux-x64-musl@0.7.2
  - @kokuin/crypto-napi-win32-arm64-msvc@0.7.2
  - @kokuin/crypto-napi-win32-x64-msvc@0.7.2

## 0.7.1

### Patch Changes

- Fall back to `nodeCrypto` when a CJS bundle leaves the binary path unresolvable, instead of throwing from `createNapiCrypto()`. `NapiLoadFailure.path` is now optional.

## 0.7.0

### Minor Changes

- Use flat params objects for provider sign, signBatch, verify, blake3 and blake3Batch. Preserve behaviour and update migration references.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/crypto-node@0.7.0
