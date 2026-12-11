import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@noble/hashes/utils.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

const bytes = readFileSync(process.argv[2])
assert.equal(
  createHash('sha256').update(bytes).digest('hex'),
  'a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0',
)
const upstream = JSON.parse(bytes)
const rfc = upstream.tests.find((test) => test.tcId === 'id-MLDSA65-Ed25519-SHA512')
const decode = (value) => new Uint8Array(Buffer.from(value, 'base64'))
const text = (value) => new TextEncoder().encode(value)
const label = text('COMPSIG-MLDSA65-Ed25519-SHA512')
const prefix = text('CompositeAlgorithmSignatures2025')
const representative = (message, domain = label) =>
  concatBytes(prefix, domain, new Uint8Array([0]), sha512(message))
const seed = decode(rfc.sk)
const message = decode(upstream.m)
const vectors = []
function add(name, values = {}) {
  vectors.push({
    name,
    seed,
    publicKey: decode(rfc.pk),
    message,
    signature: decode(rfc.s),
    valid: false,
    deterministic: false,
    ...values,
  })
}
function sign(key, msg, domain = label, context = label) {
  const keys = ml_dsa65.keygen(key.subarray(0, 32))
  const rep = representative(msg, domain)
  return concatBytes(
    ml_dsa65.sign(rep, keys.secretKey, { context, extraEntropy: false }),
    ed25519.sign(rep, key.subarray(32)),
  )
}
add('rfc10073', { valid: true })
add('non-empty-application-context', { signature: decode(rfc.sWithContext) })
const signature = sign(seed, message)
add('deterministic-rfc-seed', { signature, valid: true, deterministic: true })
const secondSeed = Uint8Array.from({ length: 64 }, (_, index) => index)
const secondMessage = new Uint8Array()
add('deterministic-empty-message', {
  seed: secondSeed,
  message: secondMessage,
  publicKey: concatBytes(
    ml_dsa65.keygen(secondSeed.subarray(0, 32)).publicKey,
    ed25519.getPublicKey(secondSeed.subarray(32)),
  ),
  signature: sign(secondSeed, secondMessage),
  valid: true,
  deterministic: true,
})
function mutate(index) {
  const result = signature.slice()
  result[index] ^= 1
  return result
}
add('corrupt-mldsa', { signature: mutate(0) })
add('corrupt-ed25519', { signature: mutate(3309) })
add('different-messages', {
  signature: concatBytes(signature.subarray(0, 3309), sign(seed, secondMessage).subarray(3309)),
})
add('different-keys', {
  signature: concatBytes(signature.subarray(0, 3309), sign(secondSeed, message).subarray(3309)),
})
add('swapped-halves', {
  signature: concatBytes(signature.subarray(3309), signature.subarray(0, 3309)),
})
add('wrong-label', { signature: sign(seed, message, text('COMPSIG-MLDSA65-Ed25519-SHA511')) })
add('wrong-mldsa-context', { signature: sign(seed, message, label, new Uint8Array()) })
add('plain-ed25519', { signature: signature.subarray(3309) })
add('plain-mldsa', { signature: signature.subarray(0, 3309) })
add('short-signature', { signature: signature.subarray(0, 3372) })
add('long-signature', { signature: concatBytes(signature, new Uint8Array(1)) })
add('short-public-key', { publicKey: decode(rfc.pk).subarray(0, 1983) })
add('long-public-key', { publicKey: concatBytes(decode(rfc.pk), new Uint8Array(1)) })
const nonCanonical = signature.slice()
nonCanonical.fill(255, 3341)
add('non-canonical-ed25519-s', { signature: nonCanonical })
const smallOrder = decode(rfc.pk)
smallOrder.fill(0, 1952)
smallOrder[1952] = 1
add('small-order-ed25519-key', { publicKey: smallOrder })
const smallR = signature.slice()
smallR.fill(0, 3309, 3341)
smallR[3309] = 1
add('small-order-ed25519-r', { signature: smallR })
const badHint = signature.slice()
badHint[3308] = 255
add('malformed-mldsa-hint', { signature: badHint })
const source =
  'RFC 10073 Appendix E; https://github.com/lamps-wg/draft-composite-sigs/blob/f0627ab34acfe1aee0abce4bee91ed2b577eab76/src/testvectors.json; SHA-256 a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0; BSD-2-Clause. Project cases generated independently with noble by scripts/import-composite-vectors.mjs.'
const encoded = vectors.map((vector) =>
  Object.fromEntries(
    Object.entries(vector).map(([key, value]) => [
      key,
      value instanceof Uint8Array ? Buffer.from(value).toString('hex') : value,
    ]),
  ),
)
writeFileSync(
  fileURLToPath(new URL('../packages/crypto-conformance/vectors/composite.json', import.meta.url)),
  `${JSON.stringify({ source, vectors: encoded }, null, 2)}\n`,
)
