---
"@kokuin/controller": patch
---

Apply member denials document-wide when any key in a member's validated document or its DID is denied. Separate leaf and authority keys in member resolution, require the composite authority key to sign member epoch events (ren/rmv/rev), and refuse Ed25519 member signatures. Raise MAX_EVENT_BYTES from 8,192 to 9,503.
