---
"@kokuin/controller": patch
---

Let `loadLog` return a `DigestedControllerLog` (built with `digestControllerLog`) so the fold memo keys on the caller's digest of the log and answers a repeat resolution without hashing or copying it.

Code that wraps `loadLog` and reads its result must now handle the digested form, and should pass the pair through unchanged so the digest keeps matching the log.
