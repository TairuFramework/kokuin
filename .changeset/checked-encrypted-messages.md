---
"@kokuin/jwe": patch
---

`decryptToken` throws `Invalid JWE header` for a header that is not a JSON object. `unwrapEnvelope` throws `Invalid envelope payload` for an encrypted payload that is not a JSON object. The payload of a `jwe-in-jws` envelope can be nested up to 128 levels deep: `wrapEnvelope` and `unwrapEnvelope` throw `Invalid envelope payload` for a deeper one. The errors for an unsupported algorithm or encryption carry fixed messages.
