---
"@kokuin/records": patch
---

`recordSignerKey` returns `null` when the header of an operation is not a JSON object. A record claim nested deeper than 128 levels is refused like any other malformed claim, and `signRecordOp` throws `RecordOpSigningError` for it.
