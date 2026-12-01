---
"@kokuin/controller": patch
---

Let `loadLog` return a `DigestedControllerLog` (built with `digestControllerLog`) so the fold memo keys on the caller's digest of the log and answers a repeat resolution without hashing or copying it.
