---
'@kokuin/crypto': patch
'@kokuin/crypto-node': patch
'@kokuin/crypto-napi': patch
'@kokuin/crypto-native': patch
'@kokuin/crypto-conformance': patch
---

Add the composite ML-DSA-65 and Ed25519 signature algorithm of RFC 10073 (`ML-DSA-65-Ed25519`) to every provider, with shared conformance cases. The native module ABI is now 2: rebuild the native binaries together with the JavaScript packages.
