---
"@kokuin/jwe": patch
---

`decryptToken` throws `Invalid JWE header` for a header that is not a JSON object. `unwrapEnvelope` throws `Invalid envelope payload` for an encrypted payload that is not a JSON object. The errors for an unsupported algorithm or encryption carry fixed messages.
