# @kokuin/crypto-napi

Strict asynchronous crypto provider for Node.js, backed by the kokuin Rust core (`crates/kokuin-crypto`) through Node-API.
It implements the `@kokuin/crypto` `CryptoProvider` contract and falls back to `@kokuin/crypto-node` when no native binary loads.

```ts
import { createNapiCrypto } from '@kokuin/crypto-napi'

const crypto = createNapiCrypto()
crypto.backend // 'napi', or 'node' after a fallback; `crypto.failure` then says why
const signature = await crypto.sign({ alg: 'EdDSA', privateKey: seed, message })
```

| Call | Route |
| --- | --- |
| Ed25519 and composite `sign` and `verify`, `blake3` | Native, on the calling thread |
| ES256 `verify` and ES256 items of `verifyBatch` | `nodeCrypto` (OpenSSL), about three times faster than the Rust P-256 verifier |
| `verifyBatch` with two or more items of one native algorithm | Native on the libuv thread pool; inputs are copied before the Promise returns |
| One-item `verifyBatch`, `signBatch` up to 32 items, `blake3Batch` up to 1 MiB | Native, on the calling thread, where the pool hop costs more than it saves |
| Larger `signBatch` and `blake3Batch` | Native on the libuv thread pool |

Verification batches group items by algorithm and restore the input order. Composite signing requires a 64-byte private key; Ed25519 requires 32 bytes.

The routes come from the [Node crypto benchmark gate](../../docs/reference/crypto-node-benchmark.md).

Measured through the provider on one x86_64 container with Node 22, against strict noble:
Ed25519 signing is about 18× faster, Ed25519 verification about 25×, and blake3 on 64 KiB about 110×.
A batch of 32 Ed25519 verifications costs about 113 µs per item and keeps the event loop free.

The backend is chosen once, when `createNapiCrypto()` runs. A missing binary, a binary built for another ABI version
or one that fails to load selects `nodeCrypto`. A native failure after construction rejects; it never falls back.

Arguments are validated in JavaScript exactly as `nobleCrypto` validates them, so every backend raises the same errors.
Every backend accepts and rejects exactly the same signatures: the shared corpus and the pinned upstream vectors run
against the Rust core, strict noble, `nodeCrypto` and this provider.

Prebuilt binaries install through `optionalDependencies` for linux x64 and arm64 (glibc 2.31 or later, and musl), macOS x64 and arm64,
and Windows x64 and arm64. Other platforms, and installs that omit optional dependencies, use `nodeCrypto`.
In this repository, `pnpm --filter @kokuin/crypto-napi run build:native` uses `@napi-rs/cli` to compile one for the current host into `native/`,
which takes precedence over an installed package. Requires Node.js 22 or later.

A bundle that moves this package away from `node_modules` must copy `napiBindingPath()` to `native/` next to its output's parent directory,
and define `import.meta.url` when its output is CommonJS. `crypto.failure` reports why a binary did not load.

## Named params migration

`CryptoProvider.verify` now accepts one `VerifyItem`: `{ alg, signature, message, publicKey }`.
`sign`, `signBatch`, `blake3` and `blake3Batch` take flat params objects.
`verifyBatch` retains its single array argument.

| Export | Named params type | Fields |
| --- | --- | --- |
| `NapiBinding.sign` | `NapiBindingSignParams` | `algorithm, privateKey, message` |
| `NapiBinding.signBatch` | `Array<NapiBindingSignParams>` | `algorithm, privateKey, message` per item |
| `NapiBinding.blake3` | `NapiBindingBlake3Params` | `input, length` |
| `NapiBinding.blake3Batch` | `NapiBindingBlake3BatchParams` | `inputs, length` |
| `NapiBinding.verify` | `NapiVerifyParams` | `algorithm, signature, message, publicKey` |
| `NapiBinding.verifyBatch` | `Array<NapiVerifyParams>` | `algorithm, signature, message, publicKey` per item |

`NapiBinding` accepts named signing, hashing and verification objects. The loader adapts them to native ABI 2: algorithm IDs are EdDSA 1, ES256 2 and ML-DSA-65-Ed25519 3. Unknown IDs throw. ABI 1 addons select the Node fallback.

These signature and typing changes preserve cryptographic results, error causes, ordering and storage behaviour.

| API | Named params type | Previous positional form |
| --- | --- | --- |
| `CryptoProvider.sign` | `CryptoProviderSignParams` | `sign(alg, privateKey, message)` |
| `CryptoProvider.signBatch` | `CryptoProviderSignBatchParams` | `signBatch(alg, items)` |
| `CryptoProvider.blake3` | `CryptoProviderBlake3Params` | `blake3(input, dkLen)` |
| `CryptoProvider.blake3Batch` | `CryptoProviderBlake3BatchParams` | `blake3Batch(inputs, dkLen)` |
