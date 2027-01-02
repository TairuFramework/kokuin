# @kokuin/deterministic

These signers support Ed25519 only and cannot act as a controller.

## Installation

```sh
npm install @kokuin/deterministic
```

## Recovery phrases

Anyone with the recovery phrase has full control of the controller. Show it once, so that the user can write it down. The application must not store it or log it. A JavaScript string cannot be overwritten.

`generateMnemonic({ runtime })` makes a 12-word English BIP-39 phrase using the supplied runtime. For recovery, call `readMnemonic(text)` with 12 or 24 English words. It normalises case and spacing and checks the checksum. It reports unknown words by position, starting at 1. It rejects input longer than 1,000 characters before normalisation.

Pass the generated phrase or the successful result's value to `await mnemonicToSeed(mnemonic)`. It derives the seed without a passphrase. It does not check the words: text that did not pass `readMnemonic` can give the seed of another controller. Overwrite the seed with `seed.fill(0)` in a `finally` block after use.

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
