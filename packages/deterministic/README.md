# @kokuin/deterministic

These signers support Ed25519 only and cannot act as a controller.

## Installation

```sh
npm install @kokuin/deterministic
```

## Crypto provider migration to 0.7.0

`HDKeyStoreParams` gains `crypto?: CryptoProvider`.
`HDKeyStore.fromSeed({ seed, basePath?, crypto? })` and `HDKeyStore.fromMnemonic({ mnemonic, basePath?, crypto? })` accept `crypto?` alongside `basePath?`.
Constructors and factories remain synchronous. Returned identities capture the provider for asynchronous software signing.
Omission selects strict `nobleCrypto`. Seed derivation and mnemonic handling retain their existing implementations. Identities support signing only.

See [provider adoption](../../docs/reference/crypto-provider.md) for selection, migration and verification policy.

## Named params migration

| Export | Named params type | Previous positional form |
| --- | --- | --- |
| `derivePrivateKey` | `DerivePrivateKeyParams` | `derivePrivateKey(seed: Uint8Array, path: string)` |
| `resolveDerivationPath` | `ResolveDerivationPathParams` | `resolveDerivationPath(keyID: string, basePath: string = DEFAULT_BASE_PATH)` |

| API | Named params type | Previous positional form |
| --- | --- | --- |
| `HDKeyStore.fromSeed` | `HDKeyStoreFromSeedParams` | `fromSeed(seed, options?)` |
| `HDKeyStore.fromMnemonic` | `HDKeyStoreFromMnemonicParams` | `fromMnemonic(mnemonic, options?)` |

## Agreement seed export

`HDKeyStore.exportAgreementSeed({ profile, gen, seq })` exports the 32-byte X-Wing seed at the controller agreement path, identical to the Ledger export for the same mnemonic. Each index must be a non-negative integer below `0x80000000`. The path is independent of the store's signing `basePath`.

Use the seed to initialise X-Wing key generation. The store refuses `entry()` and `provideIdentity()` access to `m`, `m/44'`, `m/44'/876'`, and both controller subtrees `m/44'/876'/0'` and `m/44'/876'/1'`, including descendants, custom base paths and hardened `h` aliases. Default signing keyIDs start at `2`. Agreement export derives internally and remains available.

The store never exports its root derivation seed or the raw SLIP-10 nodes from which controller keys are derived. Signing entries outside the reserved paths still expose raw signing keys through `getAsync()` and `provideAsync()`.

These signers are Ed25519 only and cannot act as a controller.
