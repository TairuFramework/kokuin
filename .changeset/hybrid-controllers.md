---
'@kokuin/controller': patch
'@kokuin/controller-conformance': patch
'@kokuin/deterministic': patch
'@kokuin/ledger-device': patch
---

Controllers publish composite ML-DSA-65 and Ed25519 signing keys only, one key per event. Logs with Ed25519 controller keys are refused, and the same seed gives a new controller DID. Device and member keys stay Ed25519.

Key names and key denials are now the digest of the encoded key. `keyFromTarget` is removed: use `keyTarget` and `isKeyTarget`. A rotation that denies a key its own state still commits to is refused. A controller-signed token without a `kid` is refused.

`createRotate` refuses a prior event, seed or profile that does not match the log.
