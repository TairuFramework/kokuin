---
"@kokuin/controller": patch
"@kokuin/token": patch
---

Add `withControllerIdentity` for a single operation and clear temporary private keys after controller derivation, signing, and decapsulation, including when a provider fails. Multi-key token identities also clear temporary decapsulation keys. A controller identity remains usable after its caller clears a Buffer seed from the keystore.
