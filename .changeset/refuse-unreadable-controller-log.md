---
'@kokuin/store-controller': patch
---

Add protectControllerLog(provider, did) to permanently refuse unreadable logs for a DID across all store APIs of that database, including scopes, transactions and savepoints. Reads and locked merges throw UnreadableControllerLogError without retaining stored content. Other DIDs and databases keep the default replacement behaviour.
