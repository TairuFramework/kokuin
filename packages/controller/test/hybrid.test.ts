import { readFileSync } from 'node:fs'
import * as crypto from '@kokuin/crypto'
import { createSigningIdentityForDID, encodePublicKey, verifyToken } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { expect, test, vi } from 'vitest'

import { digestOf } from '../src/canonical.js'
import * as derivation from '../src/derivation.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import { createRevoke, verifyEpochSignature } from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  signEvent,
  verifyInception,
  verifyReset,
  verifyRotate,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { createMemoryLogStore, type LogStore } from '../src/history.js'
import { createControllerIdentityWithKey } from '../src/identity.js'
import { decodeKey } from '../src/keys.js'
import { provideControllerIdentity } from '../src/keystore-identity.js'
import { createControllerResolver } from '../src/resolver.js'

const seed = new Uint8Array(32).fill(71)
const profile = 0
const alg = 'ML-DSA-65-Ed25519'

test('derives each signing key once per operation', async () => {
  const generator = vi.spyOn(crypto, 'compositePublicKey')
  const pairs = vi.spyOn(derivation, 'deriveKeyPair')
  try {
    const inception = await createInception({ seed, profile })
    expect(generator).toHaveBeenCalledTimes(3)
    const did = didFromInception(inception.event)
    generator.mockClear()
    await createRotate({
      seed,
      profile,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(generator).toHaveBeenCalledTimes(2)
    generator.mockClear()
    await createReset({ seed, profile, gen: 1 })
    expect(generator).toHaveBeenCalledTimes(5)
    generator.mockClear()
    pairs.mockClear()
    await provideControllerIdentity({
      entry: { keyID: 'hybrid-seed', getAsync: async () => seed, provideAsync: async () => seed },
      profile,
      logStore: createMemoryLogStore(),
    })
    expect(generator).toHaveBeenCalledTimes(3)
    expect(
      new Set(generator.mock.results.map(({ value }) => Buffer.from(value).toString('hex'))).size,
    ).toBe(3)
  } finally {
    generator.mockRestore()
    pairs.mockRestore()
  }
})

test.each(['new profile', 'sequence 1', 'later sequence', 'reset', 'concurrent winner'] as const)(
  'identity generates each distinct key once: %s',
  async (head) => {
    const inception = await createInception({ seed, profile })
    const did = didFromInception(inception.event)
    const first = await createRotate({
      seed,
      profile,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const later = await createRotate({
      seed,
      profile,
      did,
      prior: first.event,
      snapshot: { members: [], deny: [] },
    })
    const reset = await createReset({ seed, profile, gen: 1 })
    const chain =
      head === 'reset'
        ? [inception, reset]
        : head === 'later sequence'
          ? [inception, first, later]
          : [inception, first]
    const stored = { chain, events: [] }
    const memory = createMemoryLogStore()
    if (head !== 'new profile') await memory.merge({ did, update: async () => stored })
    const logStore: LogStore =
      head === 'concurrent winner'
        ? {
            get: async () => undefined,
            merge: async ({ update }) => await update(stored),
          }
        : memory
    const generator = vi.spyOn(crypto, 'compositePublicKey')
    const pairs = vi.spyOn(derivation, 'deriveKeyPair')
    const tracked = vi.spyOn(derivation.DerivedKeys.prototype, 'derive')
    try {
      const identity = await provideControllerIdentity({
        entry: { keyID: 'hybrid-seed', getAsync: async () => seed, provideAsync: async () => seed },
        profile,
        logStore,
      })
      expect(identity.id).toBe(did)
      expect(encodePublicKey({ alg, publicKey: identity.publicKey })).toBe(
        (head === 'new profile' ? inception : chain.at(-1))?.event.k[0],
      )
      const expected =
        head === 'new profile' || head === 'sequence 1' || head === 'concurrent winner' ? 3 : 4
      expect(generator).toHaveBeenCalledTimes(expected)
      expect(
        new Set(generator.mock.results.map(({ value }) => Buffer.from(value).toString('hex'))).size,
      ).toBe(expected)
      const positions = [...pairs.mock.calls, ...tracked.mock.calls].map(([{ path, alg }]) =>
        JSON.stringify({ path, alg }),
      )
      expect(new Set(positions).size).toBe(positions.length)
      expect(positions).toHaveLength(expected + (head === 'new profile' ? 1 : 2))
      const log = head === 'new profile' ? { chain: [inception], events: [] } : stored
      const token = await identity.signToken({ payload: { head } })
      const resolver = createControllerResolver({ loadLog: async () => log })
      const verified = await verifyToken({ token, keyPurpose: 'authority', methods: [resolver] })
      expect(verified.payload).toMatchObject({ iss: did, head })
      const key = log.chain.at(-1)?.event.ka[0]
      if (key == null) throw new Error('Missing agreement key')
      const sealed = xwing.encapsulate(decodeKey(key).publicKey)
      expect(await identity.decapsulate({ enc: sealed.cipherText, key })).toEqual(
        sealed.sharedSecret,
      )
    } finally {
      generator.mockRestore()
      pairs.mockRestore()
      tracked.mockRestore()
    }
  },
)

test.each([false, true])(
  'an identity made from a key does not need the array of the caller (Buffer %s)',
  async (buffer) => {
    const inception = await createInception({ seed, profile })
    const log = { chain: [inception], events: [] }
    const path = authorityPath({ profile, gen: 0, seq: 0 })
    const { privateKey } = deriveKeyPair({ seed, path, alg })
    const supplied = buffer ? Buffer.from(privateKey) : privateKey
    const identity = await createControllerIdentityWithKey({ privateKey: supplied, log })
    supplied.fill(0)
    const token = await identity.signToken({ payload: {} })
    const resolver = createControllerResolver({ loadLog: async () => log })
    const verified = await verifyToken({ token, keyPurpose: 'authority', methods: [resolver] })
    expect(verified.payload.iss).toBe(didFromInception(inception.event))
  },
)

test('a refused key leaves no copy, and the array of the caller stays', async () => {
  const inception = await createInception({ seed, profile })
  const privateKey = new Uint8Array(64).fill(3)
  const generator = vi.spyOn(crypto, 'compositePublicKey')
  try {
    await expect(
      createControllerIdentityWithKey({ privateKey, log: { chain: [inception], events: [] } }),
    ).rejects.toThrow(/current authority keys/)
    const copy = generator.mock.calls[0]?.[0]
    expect(copy).toHaveLength(64)
    expect(copy?.every((byte) => byte === 0)).toBe(true)
    expect(privateKey.every((byte) => byte === 3)).toBe(true)
  } finally {
    generator.mockRestore()
  }
})

test('inception, rotation, reset and root epoch signatures verify with composite keys', async () => {
  const inception = await createInception({ seed, profile })
  const did = didFromInception(inception.event)
  const rotate = await createRotate({
    seed,
    profile,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [] },
  })
  const reset = await createReset({ seed, profile, gen: 1 })
  expect(await verifyInception({ did, signed: inception })).toBe(true)
  expect(
    await verifyRotate({
      signed: rotate,
      prior: { digest: digestOf(inception.event), n: inception.event.n },
    }),
  ).toBe(true)
  expect(await verifyReset({ signed: reset, inception: inception.event })).toBe(true)
  const folded = await foldLog({ did, input: { chain: [inception, rotate, reset], events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  const signed = await createRevoke({
    signer: { root: { seed, profile } },
    did,
    head: folded.head,
    parents: [folded.head.epoch],
    target: 'did:key:retired-peer',
  })
  expect(await verifyEpochSignature({ signed, signer: { rootKeys: folded.head.keys } })).toBe(true)
  expect(
    await verifyEpochSignature({
      signed: { ...signed, sigs: [...signed.sigs, ...signed.sigs] },
      signer: { rootKeys: [...folded.head.keys, ...folded.head.keys] },
    }),
  ).toBe(false)
})

test.each(['k', 'n', 'kt', 'nt', 'sigs'] as const)(
  'refuses malformed controller cardinality: %s',
  async (field) => {
    const inception = await createInception({ seed, profile })
    const event = { ...inception.event }
    if (field === 'k' || field === 'n') event[field] = [...event[field], ...event[field]]
    if (field === 'kt' || field === 'nt') event[field] = 2
    const pair = deriveKeyPair({ seed, path: authorityPath({ profile, gen: 0, seq: 0 }), alg })
    const sigs = await signEvent(event, [{ alg, privateKey: pair.privateKey }])
    if (field === 'sigs') sigs.push(...sigs)
    expect(
      await foldLog({
        did: didFromInception(event),
        input: { chain: [{ event, sigs }], events: [] },
      }),
    ).toMatchObject({ ok: false, reason: 'invalid inception' })
  },
)

test('refuses a legacy controller log', async () => {
  const fixture = JSON.parse(
    readFileSync(new URL('./fixtures/step-3-controller.json', import.meta.url), 'utf8'),
  )
  expect(await foldLog({ did: fixture.did, input: fixture.log })).toMatchObject({
    ok: false,
    reason: 'invalid inception',
  })
})

test('refuses missing kid in current and historical token verification and Ed25519 controller claims', async () => {
  const inception = await createInception({ seed, profile })
  const did = didFromInception(inception.event)
  const resolver = createControllerResolver({
    loadLog: async () => ({ chain: [inception], events: [] }),
  })
  const pair = deriveKeyPair({ seed, path: authorityPath({ profile, gen: 0, seq: 0 }), alg })
  const signer = createSigningIdentityForDID({ id: did, alg, ...pair })
  const token = await signer.signToken({ payload: { act: 'write' } })
  for (const historic of [false, true])
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [resolver], historic }),
    ).rejects.toMatchObject({
      name: 'IssuerKeyNotFoundError',
    })
  const privateKey = new Uint8Array(32).fill(5)
  const forged = await createSigningIdentityForDID({
    id: did,
    alg: 'EdDSA',
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
  }).signToken({
    payload: { act: 'write' },
    header: { kid: keyTarget(inception.event.k[0] as string) },
  })
  await expect(
    verifyToken({ keyPurpose: 'authority', token: forged, methods: [resolver] }),
  ).rejects.toThrow(/header algorithm does not match/)
  expect(encodePublicKey({ alg, publicKey: pair.publicKey })).toBe(inception.event.k[0])
})

test('member epoch signatures require composite authority keys', async () => {
  const inception = await createInception({ seed, profile })
  const did = didFromInception(inception.event)
  const folded = await foldLog({ did, input: { chain: [inception], events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  const root = await createRevoke({
    signer: { root: { seed, profile } },
    did,
    head: folded.head,
    parents: [folded.head.epoch],
    target: 'did:key:removed-peer',
  })
  const event = { ...root.event, by: 'member-add' }
  const pair = deriveKeyPair({ seed, path: authorityPath({ profile, gen: 0, seq: 0 }), alg })
  expect(
    await verifyEpochSignature({
      signed: { event, sigs: await signEvent(event, [{ alg, privateKey: pair.privateKey }]) },
      signer: { memberAuthorityKey: { alg, publicKey: pair.publicKey } },
    }),
  ).toBe(true)
  const privateKey = new Uint8Array(32).fill(77)
  expect(
    await verifyEpochSignature({
      signed: { event, sigs: await signEvent(event, [{ alg: 'EdDSA', privateKey }]) },
      signer: { memberAuthorityKey: { alg: 'EdDSA', publicKey: ed25519.getPublicKey(privateKey) } },
    }),
  ).toBe(false)
})
