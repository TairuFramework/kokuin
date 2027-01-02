---
"@kokuin/controller": patch
---

`createSubjectRevoke` takes the log's `events`, which are now required, and keeps the members, leases, removals and denials that they made. Before, the new rotate kept only what the chain itself stated.
