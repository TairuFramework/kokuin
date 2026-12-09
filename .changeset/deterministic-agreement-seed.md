---
'@kokuin/deterministic': patch
'@kokuin/controller': patch
---

Export controller-derived X-Wing agreement seeds from the deterministic HD keystore with Ledger-compatible validation and a shared AgreementSeedSource capability. Remove the controller test dependency on deterministic to keep the package graph acyclic.

Refuse deterministic keystore access to controller derivation ancestors and authority, agreement and recovery subtrees through key entries and signing identities, including numeric keyIDs 0 and 1 and custom base paths. Share agreement index validation with the Ledger provider.
