---
"@kokuin/store-delegation": patch
"@kokuin/store-vault": patch
---

`createDelegationRevocationChecker` reports a capability as revoked when its stored revocation cannot be read. `createDelegationRevocationBackend(store).get` throws `TokenRevokedError` for such a row, and returns `undefined` for a readable record that is not a revocation of the requested `jti`.

The vault store checks the attributes of an entry and the descriptors of a wrapping when it reads them, and throws `INVALID_INPUT` for a row with others. The row is kept. `VaultRecordRowError` for unreadable metadata carries the same error as its `cause`.
