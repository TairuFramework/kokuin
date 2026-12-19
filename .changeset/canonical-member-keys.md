---
"@kokuin/token": patch
"@kokuin/jwe": patch
---

Member keys are read only from canonical long-form documents, as token issuers already were. The in-memory DID cache stores and returns copies, the key denial cache keeps only valid identifiers, and signed envelopes always carry the sender's long form.
