import { hexToBytes } from '@noble/hashes/utils.js'
import { expect, test } from 'vitest'

import corpus from '../../crypto-conformance/vectors/composite.json' with { type: 'json' }
import { compositePublicKey, compositeSign, compositeVerify } from '../src/composite.js'

const vectors = corpus.vectors.map((vector) => ({
  ...vector,
  privateKey: hexToBytes(vector.seed),
  publicKey: hexToBytes(vector.publicKey),
  message: hexToBytes(vector.message),
  signature: hexToBytes(vector.signature),
}))

test.each(vectors)('$name: verification', (vector) => {
  expect(compositeVerify(vector)).toBe(vector.valid)
})

test.each(vectors.filter((vector) => vector.valid))('$name: public key', (vector) => {
  expect(compositePublicKey(vector.privateKey)).toEqual(vector.publicKey)
})

test.each(vectors.filter((vector) => vector.deterministic))('$name: signature', (vector) => {
  expect(compositeSign(vector)).toEqual(vector.signature)
})

test.each([0, 32, 63, 65])('rejects private key length %i', (length) => {
  const privateKey = new Uint8Array(length)
  expect(() => compositePublicKey(privateKey)).toThrow(TypeError)
  expect(() => compositeSign({ privateKey, message: new Uint8Array() })).toThrow(TypeError)
})
