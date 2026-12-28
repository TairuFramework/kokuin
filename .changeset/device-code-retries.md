---
"@kokuin/oauth": patch
---

Device code sign-in retries failed requests and body reads. It also retries HTTP 5xx responses with no OAuth code, `server_error` or `temporarily_unavailable`. Consecutive failures double the wait up to 60 seconds while respecting longer server intervals. If the code expires before the server answers, the expiry error includes the last failure as its cause.
