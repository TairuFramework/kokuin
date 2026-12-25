---
"@kokuin/controller-conformance": patch
---

Register the epoch merge and management member tests without waiting in `describe`. A failing setup now fails each of these tests, also in runners that do not wait for `describe`.
