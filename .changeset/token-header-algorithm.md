---
'@kokuin/token': patch
'@kokuin/capability': patch
---

Refuse a token whose header `alg` differs from the algorithm of the resolved issuer key. `did:key` and `did:peer:4` accept EdDSA and ES256 keys only.
