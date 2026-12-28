---
"@kokuin/oauth": patch
---

Device code sign-in keeps trying after a lost connection, a timeout or a server error until the code expires. The wait doubles after each failed request, up to 60 seconds.
