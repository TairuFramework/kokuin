---
"@kokuin/capability": patch
---

Refuse malformed claims that the checks used to read loosely. Each is a behaviour change: a token that passed before may now be refused.

- A time claim (`exp`, `nbf`, `iat`) that is present, not `null` and not a finite number is refused with `Invalid token: <claim> must be a finite number`, instead of being coerced by the comparison (`"abc"` read as `NaN` and never expired, `"100"` as `100`).
- The child-within-parent expiry check refuses the same way when the parent's or the child's `exp` is malformed. It runs when a capability is created (`createCapability`) and in device capability policy checks, as well as along a delegation chain.
- The revocation checker refuses a token whose `jti` is present and not a string, instead of looking it up under a coerced key.
- The revocation checker refuses a token whose `iss` is not a string, before the backend is asked.
- A permission whose `act` or `res` is not a string or an array of strings matches nothing. A payload with no `act` or `res` no longer passes under a `*` parent, and a self-issued grant such as `act: ['*', 5]` no longer grants anything.
- A `cap` link that is not a compact token string is refused with `Unsupported token` when the delegation walk reaches it, in `checkCapability` and `checkDelegationChain`. A decoded token object (for example `JSON.parse(JSON.stringify(signedToken))`) used to pass, because `verifyToken` accepts one.
