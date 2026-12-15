---
"@kokuin/token": patch
---

Require three-key peer device documents with separate Ed25519 write, composite authority and X-Wing agreement keys. Add device identity creation and relationship-specific key lookup, and raise the document and derived base58 limits from measured hybrid documents.

Recognize signing identities by id, algorithm and signToken without requiring a top-level public key, while own single-key identities still require both public and private keys.
