---
"@kokuin/controller": patch
---

Export `NO_END_LEASE_SECONDS` for member leases that expire at 9999-12-31T23:59:59Z. Use it as the lease itself, do not add it to the current time.
