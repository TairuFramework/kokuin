---
"@kokuin/token": patch
"@kokuin/capability": patch
---

`decodeSignedToken` checks the header and the registered claims `iss`, `sub`, `aud`, `cap`, `exp`, `nbf` and `iat`. A token whose header or claims are malformed throws `INVALID_TOKEN`. Other claims keep the type `unknown`.

`verifyToken` throws `INVALID_TOKEN` for a header, payload or signature that cannot be decoded, for a key ID that is not a string, and for an unsigned payload that is not an object. Claims of a wrong shape still throw `ValidationError`, whose `value` is now undefined.

`assertTimeClaimsValid` throws `INVALID_TOKEN` when `exp` or `nbf` is present and not a number.

`decodePeer4` reports a document that is not JSON as `did:peer:4 doc is not valid JSON`.
