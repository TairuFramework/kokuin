# @kokuin/browser

## Installation

```sh
npm install @kokuin/browser
```

## Requirements

`BrowserKeyStore` holds a non-extractable Ed25519 signing key and requires `SubtleCrypto`
support for Ed25519. Browser identities support signing only; X25519 is not required and
new records contain no agreement secret. On an older browser without Ed25519, construction fails.

Legacy ES256 records remain available through `store.provideSigningIdentity(keyID)`;
`store.provideIdentity(keyID)` continues to require an Ed25519 record. Legacy records
are never silently re-keyed, since that would change the identity's DID.

## Verification alignment to 0.7.0

This release joins the coordinated strict-token cutover. Browser identity construction and WebCrypto signing retain their existing contracts.
Browser constructors gain no crypto option. Verification selects providers through token, capability or controller options.
Reverification rejects crafted ZIP-215-only signatures under the default policy. No historical rescan or version gate is introduced.

See [provider adoption](../../docs/reference/crypto-provider.md) for selection, migration and verification policy.

## Named params migration

| Export | Named params type | Fields |
| --- | --- | --- |
| `new BrowserKeyStore` | `BrowserKeyStoreConstructorParams` | `getStore` |

These signature and typing changes preserve cryptographic results, error causes, ordering and storage behaviour.
