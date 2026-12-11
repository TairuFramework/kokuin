# @kokuin/ledger-device

These signers support Ed25519 only and cannot act as a controller.

## Installation

```sh
npm install @kokuin/ledger-device
```

## Transport timeouts

`signToken()` and `exportAgreementSeed()` require explicit approval on the device. The APDU response
only arrives once the user presses Approve, so `LedgerTransport.send()` stays pending for as
long as the person takes to read the review screens — potentially minutes.

Transports built on `@ledgerhq/hw-transport-*` have no APDU timeout by default and work as
is. If you supply your own `LedgerTransport`, do not impose a short timeout on
`SIGN_MESSAGE` (`0x03`) or `EXPORT_KA_SEED` (`0x05`) — a transport that gives up after a few
seconds will abort every signature before it can be approved.

Rejecting a review throws `LedgerUserRejectedError` (status word `0x6985`).

## Verification dependency update to 0.7.0

This dependency patch joins the strict-token cutover. Hardware APDU signing, construction options and the device protocol remain unchanged.
Ledger construction gains no crypto option. Verification selects providers through token, capability or controller options.
The default verifier rejects crafted ZIP-215-only signatures on reverification, without a historical rescan or version gate.

See [provider adoption](../../docs/reference/crypto-provider.md) for selection, migration and verification policy.

## Named params migration

| Export | Named params type | Fields |
| --- | --- | --- |
| `new LedgerError` | `LedgerErrorParams` | `message, statusCode` |
| `new LedgerDisconnectedError` | `LedgerDisconnectedErrorParams` | `cause?` |

These signature and typing changes preserve cryptographic results, error causes, ordering and storage behaviour.

Additional APIs use the same flat params convention.

| Export | Named params type | Previous positional form |
| --- | --- | --- |
| `encodeSignMessageChunks` | `EncodeSignMessageChunksParams` | `encodeSignMessageChunks(pathBytes: Uint8Array, message: Uint8Array)` |
| `createLedgerIdentityProvider` | `CreateLedgerIdentityProviderParams` | `createLedgerIdentityProvider(params: CreateLedgerIdentityProviderParams)` |

## Agreement seed export

Identities returned by `provideIdentity()` support signing only. `exportAgreementSeed({ profile, gen, seq })`
requests the 32-byte X-Wing ka seed with `EXPORT_KA_SEED` (`0x05`). The request uses the controller's
agreement path and the existing hardened APDU path encoding. The device must derive
HKDF-SHA256 over the SLIP-10 private key at that path, with no salt and info `did:kokuin/v1|X-Wing`.
The seed leaves the device; signing private keys remain on it. This requires matching firmware.

These signers are Ed25519 only and cannot act as a controller.
