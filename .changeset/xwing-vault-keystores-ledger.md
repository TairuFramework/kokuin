---
'@kokuin/ledger-device': patch
'@kokuin/vault': patch
'@kokuin/browser': patch
'@kokuin/node': patch
'@kokuin/electron': patch
'@kokuin/expo': patch
'@kokuin/store-vault': patch
'@kokuin/controller-conformance': patch
---

Use X-Wing agreement seeds and KEM identities across Ledger, keystores, vault factors, stored vault coordinators and controller conformance checks.

Reject unavailable DID KEM keys with typed vault errors and reject malformed encapsulations as tampering.
