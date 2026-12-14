---
"@kokuin/token": patch
"@kokuin/capability": patch
"@kokuin/jwe": patch
"@kokuin/records": patch
---

Require an explicit payload type for verification and enforce device signing relationships. Recheck cached token objects when their payload type changes, use authority keys for capability grants and revocations, and classify record operations and signed JWE wrappers at their verification entry points.
