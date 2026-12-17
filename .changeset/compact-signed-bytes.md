---
"@kokuin/token": patch
---

Preserve the exact validated signing input when stringifying signed tokens, including noncanonical JSON encodings. Reject token objects whose content no longer matches their signing input.
