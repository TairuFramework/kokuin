# @kokuin/node

## 0.9.1

### Patch Changes

- Call `withSpan`, `withSyncSpan`, `withKeyLock` and `withKeyLocks` with one parameters object, as the new `@sozai/otel` and `@hozon/db` require.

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

## 0.7.1

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.0

### Minor Changes

- Pass crypto through NodeKeyStoreParams for captured software identity signing. Reopening a cached service with a different resolved provider now rejects, including omission after custom selection.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/otel@0.7.0
  - @kokuin/token@0.7.0

## 0.4.2

### Patch Changes

- Requires `@sozai/otel` `^0.4.0` (was `^0.3.4`), for OpenTelemetry SDK v3.

## 0.4.1

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.6.0

## 0.4.0

### Minor Changes

- Require `@napi-rs/keyring` 2. Version 1 read every keyring error as a missing entry, so a locked keyring or a denied macOS Keychain prompt made `get()` return `null`, and `provide()` then tried to create a key that already existed. `get()`/`getAsync()` still return `null` only when no key is stored; a failed read now throws.

## 0.3.2

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.5.0

## 0.3.1

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.4.0

## 0.3.0

### Minor Changes

- 84ecdaa: Faceted KeyStore/KeyEntry contract, reconciled across every backend.

  **Breaking.** `KeyEntry` no longer has `setAsync`/`removeAsync` — they move to a new
  `MutableKeyEntry`, so derived (HD) and identity-only (ledger) backends stop "conforming" by
  throwing and no-op'ing. The free `provideFullIdentity`/`provideFullIdentityAsync` functions are
  replaced by a `provideIdentity(keyID)` method on each store (the `IdentityProvider` contract),
  with a `provideIdentitySync` twin where the substrate allows it.

  Every store's `open()` / constructor and every `KeyEntry` constructor now takes a **single
  params object** rather than positional arguments — `NodeKeyStore.open({ service, lockPath })`,
  `ElectronKeyStore.open({ name, allowInsecureStorage, lockPath })`,
  `BrowserKeyStore.open({ name })` — matching the shape `deterministic` already used
  (`HDKeyStore.fromSeed`/`fromMnemonic` keep their name-paired positional primary).
  - **token**: adds the `MutableKeyEntry` / `KeyStore` / `IdentityProvider` contract. The
    framework-agnostic conformance suite every backend runs lives in the private
    `@kokuin/keystore-conformance` package (not published — it is test-only). Fixes `did:peer:4`
    identities being unencryptable-to (`createTokenEncrypter` threw `Invalid DID format` for every
    peer:4 recipient, so the `keyAgreement` key published in the doc was unreachable), and
    `did:key` identities from `createIdentity` being unable to decrypt.
  - **browser**: no longer mints ES256. Holds a non-extractable Ed25519 signing key plus the
    X25519 agreement key derived from it, yielding a `FullIdentity` with a `did:key` EdDSA DID.
    Existing ES256 records keep working, signing-only, via `provideSigningIdentity`; they are
    never silently re-keyed. Requires Chrome 137+, Firefox 130+, or Safari 17+ — it hard-errors
    rather than falling back, because a fallback would mint a different DID for the same keyID.
    The X25519 agreement key is stored as raw bytes rather than a non-extractable `CryptoKey`,
    because WebKit cannot persist an X25519 `CryptoKey` in IndexedDB
    (https://bugs.webkit.org/show_bug.cgi?id=312279) — without this, Safari minted a new identity
    on every reload. The signing key stays non-extractable. This is a tracked interim workaround.
  - **node**, **electron**: `PrivateKeyType` is `Uint8Array` in both (electron was base64
    `string`). Both gain an opt-in `lockPath` that closes the cross-process race on a fresh
    keyID: two processes both generate a key, and without the lock the result is unsafe — silent
    key loss on backends that upsert (Linux/libsecret), or a thrown duplicate-item error on macOS
    Keychain. `lockPath` (via `@sozai/lock`) serializes the create so both converge on one key.
    Electron also gains the prototype-pollution guard it lacked.
  - **expo**: `ExpoKeyStore` becomes a class with a cached `entry()` and a `provideAsync` lock.
    Its `entry()` no longer takes an undeclared second argument — options move to construction.
  - **deterministic**: `entry(x).keyID` now returns `x` rather than the derivation path (exposed
    separately as `path`). Non-hardened derivation paths throw.

### Patch Changes

- Updated dependencies [84ecdaa]
  - @kokuin/token@0.3.0

## 0.2.0

### Minor Changes

- 7eec1ce: Fix keystore correctness issues around data loss, concurrency and unsafe defaults:
  - `BrowserKeyEntry` now resolves `setAsync` / `removeAsync` on transaction completion rather than on request success, so a write that is later aborted no longer reports success. `provideAsync` performs its get-or-generate inside a single IndexedDB transaction instead of two, closing a race where concurrent calls could each generate a key and the last write would win.
  - `NodeKeyEntry.provideAsync` serializes its get-or-generate within the process. A cross-process race on the OS keyring remains possible: `@napi-rs/keyring` exposes no compare-and-set. `NodeKeyStore.list()` no longer decodes credentials eagerly, so one corrupt entry cannot make the whole listing throw.
  - `ElectronKeyStore.open` accepts an `allowInsecureStorage` option (default `false`). Falling back to unencrypted storage when the OS keychain is unavailable is now opt-in, and reopening a cached store with a conflicting value throws instead of silently reusing the first one.
  - The store and entry caches use null-prototype objects, so a key ID such as `constructor` returns a real entry instead of a prototype member.

  BREAKING: `ElectronKeyStore` no longer falls back to unencrypted storage by default — pass `allowInsecureStorage: true` to `open()` to restore the old behavior. The third `NodeKeyEntry` constructor argument is now the base64-encoded key (`encoded?: string`) rather than the decoded bytes (`key?: Uint8Array`).

### Patch Changes

- Updated dependencies [bcfb386]
- Updated dependencies [1ecca02]
  - @kokuin/token@0.2.0
