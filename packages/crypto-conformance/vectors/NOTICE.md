# Third-party test vectors

`external.json` is derived from the upstream files below by `scripts/import-crypto-vectors.mjs`,
which checks each file's SHA-256 before converting it. `corpus.json` is original to this project.

| Set | Source | Revision | Licence |
| --- | --- | --- | --- |
| `wycheproof-ed25519` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/ed25519_test.json` | `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` | Apache-2.0 |
| `wycheproof-ecdsa-p256` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` | `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` | Apache-2.0 |
| `supercop-ed25519` | SUPERCOP `sign.input`, as shipped in [pyca/cryptography](https://github.com/pyca/cryptography) `vectors/cryptography_vectors/asymmetric/Ed25519/sign.input` | `1c141e91050ed8b361148536f25e929a360c9164` | Apache-2.0 OR BSD-3-Clause |
| `blake3-official` | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) `test_vectors/test_vectors.json` | `f55849f89cd85083c1c9daa2c5de20766f309c00` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| `composite-rfc10073` | [lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs) `src/testvectors.json` | `f0627ab34acfe1aee0abce4bee91ed2b577eab76` | BSD-2-Clause |

Changes from upstream:

- Wycheproof Ed25519 `acceptable` vectors, which use small-order or mixed-order public keys, expect rejection.
- Wycheproof ECDSA `valid` vectors with s > n / 2 expect rejection and carry an added `HighS` flag.
- Every Wycheproof ECDSA vector also appears with its public key in compressed SEC1 form.
- `supercop-ed25519` keeps entries 0–63 and every 32nd entry after them (94 of 1,024), so message lengths reach 1,023 bytes without the full 2.4 MB file.
  Entries 0–2 are RFC 8032 section 7.1 TEST 1–3.
- blake3 keeps only the plain hash mode, truncated to its first 131 bytes.


`composite.json` imports the `id-MLDSA65-Ed25519-SHA512` public key, seeds, message and signatures.
`sWithContext` expects rejection because this API requires an empty application context.
`s` is hedged and is not a deterministic signing answer.
Project deterministic and invalid cases are original to this project.
Reproduce with `node scripts/import-composite-vectors.mjs <upstream-testvectors.json>`.
The script checks the upstream SHA-256 and uses noble primitives independently of the implementation.

## Composite vector licence notice

Copyright (c) 2022 IETF Trust and the persons identified as the document authors.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
OF THE POSSIBILITY OF SUCH DAMAGE.
