---
"@kokuin/controller": patch
"@kokuin/token": patch
---

Add `withControllerIdentity` for a single operation and clear temporary private keys after controller derivation, signing, and decapsulation, including when a provider fails. Multi-key token identities also clear temporary decapsulation keys. Crypto providers must not keep or cache the private keys they receive or the `secretKey` they return. A controller identity remains usable after its caller clears the `Buffer` that it was made from. Refused derivation input, mismatched keys, ended identities, malformed epoch events and wrong signature counts now throw `ControllerErrors` with their own reasons.
