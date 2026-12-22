---
"@kokuin/controller": patch
"@kokuin/store-controller": patch
"@kokuin/records": patch
"@kokuin/vault": patch
"@kokuin/store-vault": patch
"@kokuin/oauth": patch
"@kokuin/token": patch
"@kokuin/capability": patch
"@kokuin/store-delegation": patch
"@kokuin/ledger-device": patch
"@kokuin/browser": patch
---

Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

`VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.
