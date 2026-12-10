import { createTokenEncrypterAsync, decryptToken, encryptToken } from '@kokuin/jwe'
import { describe, expect, test } from 'vitest'

import { createInception, createRotate, didFromInception } from '../src/events.js'
import { createControllerIdentity } from '../src/identity.js'
import { createControllerResolver } from '../src/resolver.js'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

describe('encrypting to a did:kokuin: profile', () => {
  test('round-trips through a real folded log', async () => {
    const seed = new Uint8Array(32).fill(3)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const log = { chain: [inception], events: [] }
    const resolver = createControllerResolver({ loadLog: async () => log })
    const encrypter = await createTokenEncrypterAsync({ recipient: did, methods: [resolver] })
    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hello') })
    const identity = await createControllerIdentity({ seed, profile: 0, log })
    expect(decoder.decode(await decryptToken({ decrypter: identity, jwe }))).toBe('hello')
  })

  test('a rotation moves the encryption target', async () => {
    const seed = new Uint8Array(32).fill(3)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const log = { chain: [inception, rotate], events: [] }
    const resolver = createControllerResolver({ loadLog: async () => log })
    const encrypter = await createTokenEncrypterAsync({ recipient: did, methods: [resolver] })
    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hello, rotated') })
    const identity = await createControllerIdentity({ seed, profile: 0, log })
    expect(decoder.decode(await decryptToken({ decrypter: identity, jwe }))).toBe('hello, rotated')
    const old = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    await expect(decryptToken({ decrypter: old, jwe })).rejects.toThrow(/not published/)
  })

  test('JWE to did:kokuin round-trips through the controller identity', async () => {
    const seed = new Uint8Array(32).fill(4)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const log = { chain: [inception], events: [] }
    const resolver = createControllerResolver({ loadLog: async () => log })
    const encrypter = await createTokenEncrypterAsync({ recipient: did, methods: [resolver] })
    const plaintext = encoder.encode('historical ciphertext')
    const jwe = await encryptToken({ encrypter, plaintext })
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate], events: [] },
    })
    expect(await decryptToken({ decrypter: identity, jwe })).toEqual(plaintext)
  })
})
