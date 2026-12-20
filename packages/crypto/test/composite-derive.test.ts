import { hexToBytes } from '@noble/hashes/utils.js'
import { expect, test } from 'vitest'

import { deriveCompositeKeyPair } from '../src/composite.js'
import { nobleCrypto } from '../src/noble.js'
import corpus from './fixtures/composite-derive.json' with { type: 'json' }

test.each(corpus.vectors)('$name: composite derivation', async (vector) => {
  const seed = hexToBytes(vector.seed)
  const expected = {
    privateKey: hexToBytes(vector.privateKey),
    publicKey: hexToBytes(vector.publicKey),
  }
  const keys = deriveCompositeKeyPair({ seed })
  expect(keys).toEqual(expected)
  expect(keys.privateKey).toHaveLength(64)
  expect(keys.publicKey).toHaveLength(1984)
  expect(keys.privateKey.slice(32)).not.toEqual(seed)
  expect(seed).toEqual(hexToBytes(vector.seed))
  if (!nobleCrypto.compositeDeriveKeyPair) throw new Error('Missing composite derivation')
  expect(await nobleCrypto.compositeDeriveKeyPair({ seed })).toEqual(expected)
})

test.each([0, 31, 33])('rejects seed length %i', async (length) => {
  const seed = new Uint8Array(length)
  expect(() => deriveCompositeKeyPair({ seed })).toThrow(TypeError)
  if (!nobleCrypto.compositeDeriveKeyPair) throw new Error('Missing composite derivation')
  await expect(nobleCrypto.compositeDeriveKeyPair({ seed })).rejects.toThrow(TypeError)
})

test('rejects shared seeds', () => {
  expect(() => deriveCompositeKeyPair({ seed: new Uint8Array(new SharedArrayBuffer(32)) })).toThrow(
    TypeError,
  )
})
