---
"@kokuin/browser": patch
"@kokuin/capability": patch
"@kokuin/controller": patch
"@kokuin/electron": patch
"@kokuin/expo": patch
"@kokuin/jwe": patch
"@kokuin/ledger-device": patch
"@kokuin/node": patch
"@kokuin/oauth": patch
"@kokuin/records": patch
"@kokuin/store-vault": patch
"@kokuin/token": minor
"@kokuin/vault": patch
---

Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.
