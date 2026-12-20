---
"@kokuin/crypto": patch
"@kokuin/crypto-native": patch
"@kokuin/crypto-napi": patch
"@kokuin/crypto-node": patch
"@kokuin/token": patch
"@kokuin/controller": patch
"@kokuin/browser": patch
"@kokuin/controller-conformance": patch
"@kokuin/capability": patch
"@kokuin/deterministic": patch
"@kokuin/jwe": patch
"@kokuin/ledger-device": patch
"@kokuin/records": patch
"@kokuin/store-controller": patch
"@kokuin/store-delegation": patch
"@kokuin/store-vault": patch
"@kokuin/vault": patch
---

Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.
