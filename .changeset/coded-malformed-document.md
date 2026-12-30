---
"@kokuin/token": patch
---

`MalformedDocumentError` is a coded error with the reason `MALFORMED_DOCUMENT` (`KK02`).

Breaking: its `reason` is now `MALFORMED_DOCUMENT`. The previous value, such as `method-count`, is in `detail` and `data.detail`, and stays the message. The type `MalformedDocumentReason` is renamed to `MalformedDocumentDetail`.
