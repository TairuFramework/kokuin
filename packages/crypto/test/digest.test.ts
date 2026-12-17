import { blake3 } from '@noble/hashes/blake3.js'
import { fromUTF, toB32, toB64U } from '@sozai/codec'
import { expect, test } from 'vitest'

import {
  blake3B32,
  blake3B64U,
  blake3Digest,
  type CryptoProvider,
  type CryptoProviderBlake3Params,
  nobleCrypto,
} from '../src/index.js'

const text = 'yosura: café ☕'

test('hashes string input as its UTF-8 bytes with a 32-byte default length', async () => {
  const fromString = await blake3Digest({ input: text })
  const fromBytes = await blake3Digest({ input: fromUTF(text) })

  expect(fromString).toEqual(fromBytes)
  expect(fromString).toEqual(blake3(fromUTF(text), { dkLen: 32 }))
  expect(fromString).toHaveLength(32)
})

test('honours a custom output length', async () => {
  const digest = await blake3Digest({ input: text, dkLen: 16 })

  expect(digest).toEqual(blake3(fromUTF(text), { dkLen: 16 }))
  expect(digest).toHaveLength(16)
})

test('hashes through an injected provider', async () => {
  const calls: Array<CryptoProviderBlake3Params> = []
  const provider: CryptoProvider = {
    ...nobleCrypto,
    blake3(params) {
      calls.push(params)
      return Promise.resolve(new Uint8Array(params.dkLen).fill(9))
    },
  }

  const digest = await blake3Digest({ input: text, crypto: provider, dkLen: 8 })

  expect(digest).toEqual(new Uint8Array(8).fill(9))
  expect(calls).toEqual([{ input: fromUTF(text), dkLen: 8 }])
})

test('encodes the digest as base64url and base32', async () => {
  const digest = await blake3Digest({ input: text })

  await expect(blake3B64U({ input: text })).resolves.toBe(toB64U(digest))
  await expect(blake3B32({ input: text })).resolves.toBe(toB32(digest))
})
