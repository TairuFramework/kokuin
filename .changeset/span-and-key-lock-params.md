---
"@kokuin/browser": patch
"@kokuin/deterministic": patch
"@kokuin/electron": patch
"@kokuin/expo": patch
"@kokuin/ledger-device": patch
"@kokuin/node": patch
"@kokuin/otel": patch
"@kokuin/store-controller": patch
"@kokuin/store-delegation": patch
"@kokuin/store-vault": patch
"@kokuin/token": patch
---

Call `withSpan`, `withSyncSpan`, `withKeyLock` and `withKeyLocks` with one parameters object, as the new `@sozai/otel` and `@hozon/db` require.
