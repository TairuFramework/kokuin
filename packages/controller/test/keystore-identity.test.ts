import { createTokenEncrypterAsync, decryptToken, encryptToken } from '@kokuin/jwe'
import type { KeyEntry } from '@kokuin/token'
import { isControllerDID, isKEMIdentity } from '@kokuin/token'
import { mnemonicToSeedSync } from '@scure/bip39'
import { describe, expect, test } from 'vitest'

import { deriveKeyMaterial } from '../src/derivation.js'
import { createRevoke } from '../src/epoch-events.js'
import { createInception, createRotate, didFromInception, keyTarget } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { createMemoryLogStore } from '../src/history.js'
import { provideControllerIdentity } from '../src/keystore-identity.js'
import { createControllerResolver } from '../src/resolver.js'

function memoryEntry(seed?: Uint8Array): KeyEntry<Uint8Array> {
  let stored = seed
  return {
    keyID: 'test',
    async getAsync() {
      return stored ?? null
    },
    async provideAsync() {
      stored ??= new Uint8Array(32).fill(7)
      return stored
    },
  }
}

describe('provideControllerIdentity', () => {
  test('generates a fresh identity when the log store is empty', async () => {
    const seed = new Uint8Array(32).fill(7)
    const logStore = createMemoryLogStore()
    const identity = await provideControllerIdentity({
      entry: memoryEntry(seed),
      profile: 0,
      logStore,
    })

    const expectedDID = didFromInception((await createInception({ seed, profile: 0 })).event)
    expect(identity.id).toBe(expectedDID)
    expect(isKEMIdentity(identity)).toBe(true)
    const stored = await logStore.get(expectedDID)
    expect(stored?.chain).toHaveLength(1)
  })

  test('restores the same identity from an existing log', async () => {
    const seed = new Uint8Array(32).fill(7)
    const logStore = createMemoryLogStore()
    const first = await provideControllerIdentity({
      entry: memoryEntry(seed),
      profile: 0,
      logStore,
    })
    const second = await provideControllerIdentity({
      entry: memoryEntry(seed),
      profile: 0,
      logStore,
    })
    expect(second.id).toBe(first.id)
  })

  test('a different profile under the same seed is a different DID', async () => {
    const seed = new Uint8Array(32).fill(7)
    const logStore = createMemoryLogStore()
    const a = await provideControllerIdentity({ entry: memoryEntry(seed), profile: 0, logStore })
    const b = await provideControllerIdentity({ entry: memoryEntry(seed), profile: 1, logStore })
    expect(a.id).not.toBe(b.id)
  })

  test('resolves the current key after a rotate', async () => {
    const seed = new Uint8Array(32).fill(7)
    const logStore = createMemoryLogStore()
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    await logStore.merge({
      did,
      update: async () => ({ chain: [inception, rot], events: [] }),
    })

    const identity = await provideControllerIdentity({
      entry: memoryEntry(seed),
      profile: 0,
      logStore,
    })
    expect(identity.id).toBe(did)
    const token = await identity.signToken({ payload: { sub: 'x' } })
    expect(token.header.kid).toBe(keyTarget(rot.event.k[0] as string))
  })

  test('restores from a stored log carrying epoch events, and keeps them', async () => {
    const seed = new Uint8Array(32).fill(7)
    const logStore = createMemoryLogStore()
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const folded = await foldLog({ did, input: { chain: [inception], events: [] } })
    if (!folded.ok) throw new Error('did not fold')
    const revoke = await createRevoke({
      signer: { root: { seed, profile: 0 } },
      did,
      head: folded.head,
      parents: [folded.head.epoch],
      target: 'did:key:zPeer',
    })
    await logStore.merge({
      did,
      update: async () => ({ chain: [inception], events: [revoke] }),
    })

    const identity = await provideControllerIdentity({
      entry: memoryEntry(seed),
      profile: 0,
      logStore,
    })
    expect(identity.id).toBe(did)
    expect((await logStore.get(did))?.events).toEqual([revoke])
  })
})

test('the resolved KEMIdentity decrypts a JWE encrypted to its agreement key', async () => {
  const seed = new Uint8Array(32).fill(7)
  const logStore = createMemoryLogStore()
  const identity = await provideControllerIdentity({
    entry: memoryEntry(seed),
    profile: 0,
    logStore,
  })

  const resolver = createControllerResolver({ loadLog: async (did) => logStore.get(did) })
  const encrypter = await createTokenEncrypterAsync({ recipient: identity.id, methods: [resolver] })
  const plaintext = new TextEncoder().encode('sealed to the controller')
  const jwe = await encryptToken({ encrypter, plaintext })

  const decrypted = await decryptToken({ decrypter: identity, jwe })
  expect(decrypted).toEqual(plaintext)
})

test('drives end to end from mnemonic-derived key material', async () => {
  const seed = deriveKeyMaterial({
    seed: mnemonicToSeedSync('test test test test test test test test test test test junk'),
    path: "m/44'/876'/0'",
    alg: 'ML-DSA-65-Ed25519',
  })
  const logStore = createMemoryLogStore()

  const identity = await provideControllerIdentity({
    entry: memoryEntry(seed),
    profile: 0,
    logStore,
  })

  expect(isControllerDID(identity.id)).toBe(true)
  expect(isKEMIdentity(identity)).toBe(true)

  const again = await provideControllerIdentity({
    entry: memoryEntry(seed),
    profile: 0,
    logStore,
  })
  expect(again.id).toBe(identity.id)
})
