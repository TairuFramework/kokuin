# Kokuin Ledger App

These signers support Ed25519 only and cannot act as a controller.

BOLOS application for Ledger Nano S+ providing Ed25519 signing and consent-controlled X-Wing seed export for Kokuin identity.

## APDU Protocol

**CLA**: `0xE0`

| INS    | Command           | Input                          | Output                        | Confirmation |
| ------ | ----------------- | ------------------------------ | ----------------------------- | ------------ |
| `0x01` | `GET_APP_VERSION` | none                           | 3 bytes (major, minor, patch) | No           |
| `0x02` | `GET_PUBLIC_KEY`  | encoded path                   | 32-byte Ed25519 public key    | No           |
| `0x03` | `SIGN_MESSAGE`    | encoded path + chunked message | 64-byte Ed25519 signature     | Yes          |
| `0x05` | `EXPORT_KA_SEED`  | encoded agreement path         | 32-byte X-Wing seed           | Yes          |

### Derivation Path Encoding

```
[component_count: 1 byte] [components: 4 bytes each, big-endian with hardened bit]
```

All components must be hardened (SLIP-0010 Ed25519). Example: `m/44'/876'/0'` encodes as `03 8000002C 8000036C 80000000`.

`EXPORT_KA_SEED` accepts exactly `m/44'/876'/0'/<profile>'/1'/<gen>'/<seq>'`, with no trailing bytes. Invalid paths return `0x6A80`. Empty input returns `0x6700`. The removed instruction `0x04` returns `0x6D00`.

`GET_PUBLIC_KEY` and `SIGN_MESSAGE` retain legacy paths of up to six components.
Seven-component paths must be authority paths, `m/44'/876'/0'/<profile>'/0'/<gen>'/<seq>'`.
Agreement nodes cannot be used for Ed25519 signatures or public keys.

During message accumulation, `SIGN_MESSAGE` continuation chunks extend the current request, and a valid `P1_FIRST` replaces it with a fresh request. `GET_APP_VERSION` returns the version without changing the accumulation. Every other APDU returns `0x6985`. Rejected chunks, including invalid first chunks, preserve the full context. The host rejects messages over the firmware limit of 8192 bytes before sending signing APDUs.

While either review is pending, the dispatcher refuses every APDU with `0x6985` without changing the pending context.
The SDK may refuse the command earlier with `0x6901` (APDU command not allowed).
SDK UX events remain available to approve or reject the original request.

### SIGN_MESSAGE Chunking

| P1     | P2     | Meaning                                                                  |
| ------ | ------ | ------------------------------------------------------------------------ |
| `0x00` | `0x00` | First and only chunk — includes path + message, triggers signing         |
| `0x00` | `0x80` | First chunk of multi-chunk — includes path + message start, more to come |
| `0x80` | `0x80` | Continuation chunk — message data, more to come                          |
| `0x80` | `0x00` | Last continuation chunk — triggers signing                               |

### Status Words

| Code     | Meaning                         |
| -------- | ------------------------------- |
| `0x9000` | Success                         |
| `0x6700` | Wrong data length               |
| `0x6985` | User rejected, review pending, or unrelated APDU during message accumulation |
| `0x6A80` | Invalid data                    |
| `0x6A82` | App not open                    |
| `0x6D00` | Unknown INS                     |
| `0x6E00` | Unknown CLA                     |
| `0x6F00` | Internal error                  |

### Approval screens

`SIGN_MESSAGE` and `EXPORT_KA_SEED` require explicit on-device approval.
The confirmation uses NBGL on Nano S+.

**Sign message** review shows "Review message", **Account**, **Digest**, and "Sign message".
The digest is the full SHA-256 of the message, paginated as 64 hexadecimal characters.

**Seed export** review shows "Review key export", **Profile**, **Generation**, **Sequence**, and **Warning**.
The warning reads exactly:

> Exports a decryption key to this computer. Anything encrypted to it can be read there.

"Export seed" approves the export. "Reject operation" rejects it.
Rejection returns `0x6985` without response data or deriving any secret.

## Build

Requires Docker.

```bash
cd apps/ledger

# Build only
docker compose run --rm build

# Build output: bin/app.elf
```

The build uses `ghcr.io/ledgerhq/ledger-app-builder` targeting the Nano S+ SDK (API level 26) with SLIP-0010 Ed25519 derivation.

## Test

Integration tests run against the Speculos emulator using a deterministic mnemonic seed.

```bash
# From repo root — builds if needed, starts Speculos, runs the suite, stops emulator
./tests/ledger/test-speculos.sh

# Force rebuild
./tests/ledger/test-speculos.sh --build

# Keep Speculos running after tests (for debugging)
./tests/ledger/test-speculos.sh --keep
```

Speculos exposes port 9999 (configurable via `SPECULOS_PORT`) for its REST API.

### What the tests verify

Integration tests in `tests/ledger/test/speculos.test.ts`:
- **APDU protocol**: version, public key derivation (deterministic, path-dependent)
- **IdentityProvider**: `provideIdentity()` returns `SigningIdentity` with `did:key:z...` DID
- **Signing**: `signToken()` produces JWTs verifiable by standard Ed25519 verification
- **Seed export**: `exportAgreementSeed()` matches the software X-Wing seed derivation
- **Review rejection and guards**: rejecting the SIGN or seed export review returns `0x6985`; a stray continuation chunk after a completed signature returns `0x6A80`
- **Cross-compatibility**: same mnemonic produces identical DIDs and verifiable signatures as `@kokuin/deterministic`; agreement seeds match `@kokuin/controller`

The suite runs unattended: the harness posts a Speculos automation ruleset that drives the NBGL review to Approve (and, for the rejection tests, to Reject).

Tests auto-skip if Speculos is not available.

## TypeScript Client

The `@kokuin/ledger-device` package provides the TypeScript client. See `packages/ledger-device/`.

```ts
import TransportNodeHID from '@ledgerhq/hw-transport-node-hid'
import { createLedgerIdentityProvider } from '@kokuin/ledger-device'

const transport = await TransportNodeHID.create()
const provider = createLedgerIdentityProvider({ transport })
const identity = await provider.provideIdentity('2')
const seed = await provider.exportAgreementSeed({ profile: 0, gen: 0, seq: 0 })
```

## SDK Implementation Notes

### Ed25519 Public Key Compression

The BOLOS SDK returns Ed25519 public keys in 65-byte uncompressed format: `0x04 || X(32, big-endian) || Y(32, big-endian)`. Converting to the standard 32-byte compressed format (RFC 8032) requires reversing Y from big-endian to little-endian and encoding the sign of X in the MSB — the same approach used by the Solana and Stellar Ledger apps.

### X-Wing Seed Export

The approved export derives the SLIP-10 Ed25519 private node at the agreement path.
HKDF-SHA256 extracts with a 32-byte zero salt and expands with info `did:kokuin/v1|X-Wing` to 32 bytes.
Approval revalidates all seven hardened agreement-path components before deriving.
Stale approval and rejection callbacks do not send unsolicited responses.
A shared cleanup path clears the private node, HMAC context, salt, PRK, output seed, SDK response buffer, and request context.
The cleanup also runs on cryptographic errors and caught SDK exceptions.

### SDK Functions

| Function                                                           | Purpose                                   |
| ------------------------------------------------------------------ | ----------------------------------------- |
| `bip32_derive_with_seed_init_privkey_256(HDW_ED25519_SLIP10, ...)` | SLIP-10 Ed25519 key derivation            |
| `bip32_derive_with_seed_get_pubkey_256(HDW_ED25519_SLIP10, ...)`   | Ed25519 public key (65-byte uncompressed) |
| `cx_eddsa_sign_no_throw`                                           | Ed25519 signing                           |
| `cx_hmac_sha256_init_no_throw`                                     | HKDF-SHA256 HMAC initialisation           |
| `cx_hmac_no_throw`                                                 | HKDF extract and expand                   |

These signers are Ed25519 only and cannot act as a controller.
