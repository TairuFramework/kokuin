---
'@kokuin/crypto': patch
'@kokuin/token': patch
'@kokuin/jwe': patch
'@kokuin/controller': patch
---

Remove classical key agreement descriptors, identities, derivation and JWE encryption. Use X-Wing KEM identities and HPKE JWE encryption; signing identities no longer provide agreement.
