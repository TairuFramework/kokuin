---
"@kokuin/crypto": minor
"@kokuin/crypto-native": minor
"@kokuin/crypto-napi": minor
"@kokuin/crypto-node": minor
"@kokuin/token": minor
"@kokuin/controller": minor
"@kokuin/browser": patch
"@kokuin/controller-conformance": patch
"@kokuin/capability": minor
"@kokuin/deterministic": patch
"@kokuin/jwe": patch
"@kokuin/ledger-device": patch
"@kokuin/records": minor
"@kokuin/store-controller": patch
"@kokuin/store-delegation": patch
"@kokuin/store-vault": patch
"@kokuin/vault": patch
---

Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.
