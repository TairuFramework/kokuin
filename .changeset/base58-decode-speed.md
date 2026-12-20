---
"@kokuin/token": patch
---

Speed up base58 decoding with a precomputed digit table, balanced BigInt construction and unsigned 32-bit byte extraction. Avoid BigInt hexadecimal conversion on Hermes while preserving encodings, limits and invalid-character errors.
