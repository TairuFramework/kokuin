import {
  type CryptoProvider,
  compositePublicKey,
  nobleCrypto,
  type SignItem,
  type VerifyItem,
} from '@kokuin/crypto'
import { encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@noble/hashes/utils.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { fromB64U, toB64U } from '@sozai/codec'
import { beforeEach, expect, test, vi } from 'vitest'

import { canonicalBytes, digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import { TOO_MANY_FAILED_SIGNATURES } from '../src/epoch.js'
import { createAdd, createRemove, createRenew, createRevoke } from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFor,
  didFromInception,
  keyTarget,
  signEvent,
  verifyInception,
  verifySignatures,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { clearFoldMemo } from '../src/fold-memo.js'
import { authoritativeLog, createMemoryLogStore } from '../src/history.js'
import { createControllerIdentity, createControllerIdentityWithKey } from '../src/identity.js'
import { provideControllerIdentity } from '../src/keystore-identity.js'
import { MAX_FAILED_SIGNATURES } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { epochHeads, mergeLogs, pruneLog } from '../src/log.js'
import { enumerateProfiles } from '../src/profiles.js'
import { createControllerResolver } from '../src/resolver.js'
import {
  createSubjectRevoke,
  subjectRevokeIndex,
  subjectRevokeIndices,
} from '../src/subject-revoke.js'
import { resolveBranches } from '../src/supersede.js'
import { memberDID } from './member-fixture.js'

const seed = new Uint8Array(32).fill(19)

function provider(verify?: (items: Array<VerifyItem>) => Promise<Array<boolean>>) {
  const signed: Array<Array<SignItem>> = []
  const verified: Array<Array<VerifyItem>> = []
  const counts = { sign: 0, signBatch: 0, verify: 0, verifyBatch: 0, blake3: 0, blake3Batch: 0 }
  const crypto: CryptoProvider = {
    async sign(...args) {
      counts.sign++
      return nobleCrypto.sign(...args)
    },
    async verify(...args) {
      counts.verify++
      return nobleCrypto.verify(...args)
    },
    async blake3(...args) {
      counts.blake3++
      return nobleCrypto.blake3(...args)
    },
    async blake3Batch(...args) {
      counts.blake3Batch++
      return nobleCrypto.blake3Batch(...args)
    },
    async signBatch({ alg, items }) {
      counts.signBatch++
      signed.push(structuredClone(items))
      return nobleCrypto.signBatch({ alg, items })
    },
    async verifyBatch(items) {
      counts.verifyBatch++
      verified.push(structuredClone(items))
      return verify ? verify(items) : nobleCrypto.verifyBatch(items)
    },
  }
  return { crypto, signed, verified, counts }
}

beforeEach(clearFoldMemo)

test('signing and verification use ordered provider batches over canonical bytes', async () => {
  const p = provider()
  const icp = await createInception({ seed, profile: 0, crypto: p.crypto })
  expect(p.signed).toHaveLength(1)
  expect(p.signed[0]?.[0]?.message).toEqual(canonicalBytes(icp.event))
  const keys = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)]
  const sigs = await signEvent(
    icp.event,
    keys.map((privateKey) => ({ alg: 'EdDSA', privateKey })),
    p,
  )
  expect(sigs).toEqual(
    await Promise.all(
      keys.map(async (key) => {
        return toB64U(
          await nobleCrypto.sign({
            alg: 'EdDSA',
            privateKey: key,
            message: canonicalBytes(icp.event),
          }),
        )
      }),
    ),
  )
  expect(p.signed[1]?.map((item) => item.privateKey)).toEqual(keys)
  expect(
    await verifyInception({ signed: icp, did: didFromInception(icp.event), crypto: p.crypto }),
  ).toBe(true)
  expect(p.verified).toHaveLength(1)
  expect(p.verified[0]?.[0]?.message).toEqual(canonicalBytes(icp.event))
  await createReset({ seed, profile: 0, gen: 1, snapshot: undefined, crypto: p.crypto })
  expect(p.signed).toHaveLength(3)
  expect(p.counts).toEqual({
    sign: 0,
    signBatch: 3,
    verify: 0,
    verifyBatch: 1,
    blake3: 0,
    blake3Batch: 0,
  })
})

test('stray caller fields cannot displace the event a fold verifies', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const stray = { signed: [], event: icp.event, sigs: ['!'], keys: [] }
  const result = await foldLog({ did, input: { chain: [icp], events: [] }, ...stray })
  expect(result.ok).toBe(true)
})

test('provider failures escape verification and folds unchanged and remain retryable', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const sentinel = new Error('provider unavailable')
  const p = provider(async () => {
    throw sentinel
  })
  await expect(
    verifySignatures({ event: icp.event, sigs: icp.sigs, keys: icp.event.k, crypto: p.crypto }),
  ).rejects.toBe(sentinel)
  await expect(
    foldLog({ did, input: { chain: [icp], events: [] }, crypto: p.crypto }),
  ).rejects.toBe(sentinel)
  expect(
    await verifySignatures({ event: icp.event, sigs: ['!'], keys: icp.event.k, crypto: p.crypto }),
  ).toBe(false)
  const history = createMemoryLogStore()
  const resolver = createControllerResolver({
    crypto: p.crypto,
    history,
    loadLog: async () => ({ chain: [icp], events: [] }),
  })
  for (let i = 0; i < 2; i++)
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toBe(sentinel)
  expect(await history.get(did)).toBeUndefined()
  expect(p.verified).toHaveLength(4)
})

for (const failure of [false, new Error('provider failed')]) {
  for (const withHistory of [false, true]) {
    for (const frozen of [false, true]) {
      test(`fold memo isolates provider policy with history=${withHistory}, frozen=${frozen}, failure=${String(failure)}`, async () => {
        const icp = await createInception({ seed, profile: 0 })
        const did = didFromInception(icp.event)
        const log: ControllerLog = { chain: [icp], events: [] }
        const permissive = provider(async (items) => items.map(() => true))
        const rejecting = provider(async (items) => {
          if (failure) throw failure
          return items.map(() => false)
        })
        const history = withHistory ? createMemoryLogStore() : undefined
        const first = createControllerResolver({
          ...permissive,
          history,
          loadLog: async () => structuredClone(log),
        })
        await first.resolve({
          did,
          header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
        })
        expect(permissive.verified.length).toBeGreaterThan(0)
        const resolver = createControllerResolver({
          ...rejecting,
          history,
          loadLog: async () => structuredClone(log),
        })
        const view = frozen ? resolver.frozen() : resolver
        const outcomes = await Promise.allSettled([
          view.resolve({
            did,
            header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
          }),
          view.resolve({
            did,
            header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
          }),
        ])
        expect(outcomes.map((result) => result.status)).toEqual(['rejected', 'rejected'])
        expect(rejecting.verified).toHaveLength(1)
        await expect(
          view.resolve({
            did,
            header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
          }),
        ).rejects.toThrow()
        expect(rejecting.verified).toHaveLength(2)
        const second = createControllerResolver({
          ...rejecting,
          history,
          loadLog: async () => structuredClone(log),
        })
        await expect(
          second.resolve({
            did,
            header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
          }),
        ).rejects.toThrow()
        expect(rejecting.verified).toHaveLength(3)
      })
    }
  }
}

test('hostile epoch candidates stop at the failed signature budget in causal order', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const folded = await foldLog({ did, input: { chain: [icp], events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  const events = await Promise.all(
    Array.from({ length: MAX_FAILED_SIGNATURES + 10 }, async (_, index) => {
      return await createRevoke({
        did,
        head: folded.head,
        parents: [folded.head.epoch],
        signer: { root: { seed, profile: 0 } },
        target: `did:key:hostile${index}`,
      })
    }),
  )
  const p = provider(async (items) => {
    return items.map((item) => new TextDecoder().decode(item.message).includes('"t":"icp"'))
  })
  const result = await foldLog({
    did,
    input: { chain: [icp], events: events.toReversed() },
    crypto: p.crypto,
  })
  expect(result).toEqual({ ok: false, reason: TOO_MANY_FAILED_SIGNATURES, index: -1 })
  expect(p.verified).toHaveLength(MAX_FAILED_SIGNATURES + 2)
  const order = events
    .toSorted((a, b) => (digestOf(a.event) < digestOf(b.event) ? -1 : 1))
    .slice(0, MAX_FAILED_SIGNATURES + 1)
  expect(p.verified.slice(1).map((batch) => batch[0]?.message)).toEqual(
    order.map(({ event }) => canonicalBytes(event)),
  )
}, 30_000)

test('profile enumeration stays synchronous without provider operations', () => {
  const methods = ['sign', 'signBatch', 'verify', 'verifyBatch', 'blake3', 'blake3Batch'] as const
  const spies = methods.map((method) => {
    return vi.spyOn(nobleCrypto, method).mockImplementation(() => {
      throw new Error('unexpected provider operation')
    })
  })
  try {
    const entries = enumerateProfiles({ seed, count: 2 })
    expect(Array.isArray(entries)).toBe(true)
    expect(entries.map(({ did }) => did)).toEqual([
      didFor({ seed, profile: 0 }),
      didFor({ seed, profile: 1 }),
    ])
    expect(spies.every((spy) => spy.mock.calls.length === 0)).toBe(true)
  } finally {
    spies.forEach((spy) => {
      spy.mockRestore()
    })
  }
})

test('refuses multiple root signatures before calling the provider', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const privateKeys = Array.from({ length: 17 }, (_, index) => new Uint8Array(64).fill(index + 1))
  const keys = privateKeys.map((key) =>
    encodePublicKey({ publicKey: compositePublicKey(key), alg: 'ML-DSA-65-Ed25519' }),
  )
  const sigs = await signEvent(
    icp.event,
    privateKeys.map((privateKey) => ({ alg: 'ML-DSA-65-Ed25519', privateKey })),
  )
  expect(
    await verifySignatures({ event: icp.event, sigs: sigs.slice(0, 1), keys: keys.slice(0, 1) }),
  ).toBe(true)
  const p = provider()
  expect(await verifySignatures({ event: icp.event, sigs, keys, crypto: p.crypto })).toBe(false)
  expect(p.verified).toHaveLength(0)
})

test('all controller builders and identity signers retain the selected provider', async () => {
  const p = provider()
  const icp = await createInception({ seed, profile: 0, crypto: p.crypto })
  const did = didFromInception(icp.event)
  const log = { chain: [icp], events: [] }
  const folded = await foldLog({ did, input: log, crypto: p.crypto })
  if (!folded.ok) throw new Error(folded.reason)
  const base = { crypto: p.crypto, did, head: folded.head, parents: [folded.head.epoch] }
  const signer = { root: { seed, profile: 0 } }
  const key = encodePublicKey({
    publicKey: ed25519.getPublicKey(new Uint8Array(32).fill(2)),
    alg: 'EdDSA',
  })
  const add = await createAdd({
    ...base,
    seed,
    profile: 0,
    member: { did: memberDID(key), key, lease: 100 },
  })
  await createRenew({ ...base, signer, add: digestOf(add.event), lease: 200 })
  await createRemove({ ...base, signer, add: digestOf(add.event) })
  const rev = await createRevoke({ ...base, signer, target: 'did:key:revoked' })
  await createRotate({
    crypto: p.crypto,
    seed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  const revoked = await createSubjectRevoke({
    crypto: p.crypto,
    seed,
    profile: 0,
    did,
    chain: [icp],
    events: [],
    subject: 'did:key:revoked',
  })
  expect(p.signed).toHaveLength(7)
  const identity = await createControllerIdentity({ crypto: p.crypto, seed, profile: 0, log })
  const privateKey = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  }).privateKey
  const keyed = await createControllerIdentityWithKey({ crypto: p.crypto, privateKey, log })
  await identity.signToken({ payload: { example: true } })
  await keyed.signToken({ payload: { example: true } })
  expect(p.counts.sign).toBe(2)
  const history = createMemoryLogStore()
  const provisioned = await provideControllerIdentity({
    crypto: p.crypto,
    profile: 0,
    logStore: history,
    entry: { keyID: 'controller-root', getAsync: async () => seed, provideAsync: async () => seed },
  })
  await provisioned.signToken({ payload: { example: true } })
  expect(p.counts.sign).toBe(3)
  expect(p.signed).toHaveLength(8)
  const seen = p.verified.length
  expect(await epochHeads({ did, log: { ...log, events: [rev] }, crypto: p.crypto })).toEqual([
    digestOf(rev.event),
  ])
  expect(
    await subjectRevokeIndex({
      did,
      chain: [icp, revoked],
      subject: 'did:key:revoked',
      crypto: p.crypto,
    }),
  ).toBe(1)
  expect(
    await subjectRevokeIndices({
      did,
      chain: [icp, revoked],
      subject: 'did:key:revoked',
      crypto: p.crypto,
    }),
  ).toEqual([1])
  await mergeLogs({ did, left: log, right: { ...log, events: [rev] }, crypto: p.crypto })
  await pruneLog({ did, input: { ...log, events: [rev] }, crypto: p.crypto })
  await resolveBranches({ did, chains: [[icp]], crypto: p.crypto })
  await authoritativeLog({ crypto: p.crypto, did, loaded: log, seen: undefined, context: 'test' })
  expect(p.verified.length).toBeGreaterThan(seen)
})

test('default controller verification refuses message-independent small-order forgeries', async () => {
  const icp = await createInception({ seed, profile: 0 })
  expect(await verifyInception({ signed: icp, did: didFromInception(icp.event) })).toBe(true)
  const privateKey = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  }).privateKey
  const publicKey = compositePublicKey(privateKey)
  const identityPoint = new Uint8Array(32)
  identityPoint[0] = 1
  publicKey.set(identityPoint, 1952)
  const event = { ...icp.event, k: [encodePublicKey({ publicKey, alg: 'ML-DSA-65-Ed25519' })] }
  const [signed] = await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey }])
  if (signed === undefined) throw new Error('missing signature')
  const signature = fromB64U(signed)
  signature.fill(0, 3309)
  signature[3309] = 1
  const label = new TextEncoder().encode('COMPSIG-MLDSA65-Ed25519-SHA512')
  const representative = concatBytes(
    new TextEncoder().encode('CompositeAlgorithmSignatures2025'),
    label,
    new Uint8Array([0]),
    sha512(canonicalBytes(event)),
  )
  expect(
    ml_dsa65.verify(signature.subarray(0, 3309), representative, publicKey.subarray(0, 1952), {
      context: label,
    }),
  ).toBe(true)
  expect(ed25519.verify(signature.subarray(3309), representative, identityPoint)).toBe(true)
  const forged = { event, sigs: [toB64U(signature)] }
  const did = didFromInception(event)
  const p = provider()
  expect(await verifyInception({ signed: forged, did, crypto: p.crypto })).toBe(false)
  expect(p.verified).toHaveLength(1)
  expect(await foldLog({ did, input: { chain: [forged], events: [] } })).toEqual({
    ok: false,
    reason: 'invalid inception',
    index: 0,
  })
})

function gatedProvider() {
  let release: () => void = () => {
    throw new Error('verification has not started')
  }
  let started: () => void = () => {
    throw new Error('verification has not started')
  }
  const waiting = new Promise<void>((resolve) => {
    started = resolve
  })
  const gate = new Promise<void>((resolve) => {
    release = resolve
  })
  const p = provider(async (items) => {
    const result = await nobleCrypto.verifyBatch(items)
    started()
    await gate
    return result
  })
  return { crypto: p.crypto, waiting, release: () => release() }
}

test('folds retain authenticated inception, rotate and epoch bytes during suspension', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  const folded = await foldLog({ did, input: { chain: [icp, rotate], events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  const revoke = await createRevoke({
    did,
    head: folded.head,
    parents: [folded.head.epoch],
    signer: { root: { seed, profile: 0 } },
    target: 'did:key:original',
  })
  const original = { chain: [icp, rotate], events: [revoke] }
  const expected = await foldLog({ did, input: structuredClone(original) })
  const mutableInception = structuredClone(icp)
  const mutableRotate = structuredClone(rotate)
  const log = { chain: [mutableInception, mutableRotate], events: [structuredClone(revoke)] }
  const p = gatedProvider()
  const pending = foldLog({ did, input: log, crypto: p.crypto })
  await p.waiting
  mutableInception.event.k = [...mutableRotate.event.k]
  mutableRotate.event.d = ['did:key:forged']
  const mutableRevoke = log.events[0]
  if (mutableRevoke === undefined) throw new Error('missing revoke fixture')
  mutableRevoke.event.x = 'did:key:forged'
  p.release()
  expect(await pending).toEqual(expected)
})

test('memo keys, persisted logs and folded state share the authenticated snapshot', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const pristine = { chain: [icp], events: [] }
  let loaded = structuredClone(pristine)
  const p = gatedProvider()
  const history = createMemoryLogStore()
  const resolver = createControllerResolver({
    crypto: p.crypto,
    history,
    loadLog: async () => loaded,
  })
  const pending = resolver.resolve({
    did,
    header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
  })
  await p.waiting
  const mutable = loaded.chain[0]
  if (mutable === undefined) throw new Error('missing inception fixture')
  mutable.event.k = (await createInception({ seed, profile: 1 })).event.k
  p.release()
  const expectedKey = compositePublicKey(
    deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    }).privateKey,
  )
  expect(await pending).toEqual({ alg: 'ML-DSA-65-Ed25519', publicKey: expectedKey })
  expect(await history.get(did)).toEqual(pristine)
  loaded = structuredClone(pristine)
  const second = createControllerResolver({ crypto: p.crypto, loadLog: async () => loaded })
  expect(
    await second.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
    }),
  ).toEqual({
    alg: 'ML-DSA-65-Ed25519',
    publicKey: expectedKey,
  })
})

test('branch winners own the authenticated chain during verification', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const pristine = structuredClone(icp)
  const p = gatedProvider()
  const pending = resolveBranches({ did, chains: [[icp]], crypto: p.crypto })
  await p.waiting
  icp.event.k = (await createInception({ seed, profile: 1 })).event.k
  p.release()
  expect(await pending).toEqual({ ok: true, winner: [pristine], superseded: 0 })
})

test('identity construction captures private material before verification suspends', async () => {
  for (const keyed of [false, true]) {
    const privateSeed = seed.slice()
    const icp = await createInception({ seed: privateSeed, profile: 0 })
    const did = didFromInception(icp.event)
    const privateKey = deriveKeyPair({
      seed: privateSeed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    }).privateKey
    const p = gatedProvider()
    const log = { chain: [icp], events: [] }
    const pending = keyed
      ? createControllerIdentityWithKey({ crypto: p.crypto, privateKey, log })
      : createControllerIdentity({ crypto: p.crypto, seed: privateSeed, profile: 0, log })
    await p.waiting
    privateSeed.fill(0)
    privateKey.fill(0)
    p.release()
    const identity = await pending
    expect(identity.id).toBe(did)
    expect(identity.publicKey).toEqual(
      deriveKeyPair({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
        alg: 'ML-DSA-65-Ed25519',
      }).publicKey,
    )
  }
})

for (const invalidFirst of [true, false]) {
  test(`sixteen root signatures are refused before verification with invalidFirst=${invalidFirst}`, async () => {
    const icp = await createInception({ seed, profile: 0 })
    const privateKeys = Array.from({ length: 16 }, (_, index) => new Uint8Array(64).fill(index + 1))
    const keys = privateKeys.map((key) =>
      encodePublicKey({ publicKey: compositePublicKey(key), alg: 'ML-DSA-65-Ed25519' }),
    )
    const sigs = await signEvent(
      icp.event,
      privateKeys.map((privateKey) => ({ alg: 'ML-DSA-65-Ed25519', privateKey })),
    )
    expect(
      await verifySignatures({ event: icp.event, sigs: sigs.slice(0, 1), keys: keys.slice(0, 1) }),
    ).toBe(true)
    if (invalidFirst) sigs[0] = toB64U(new Uint8Array(3373))
    const p = provider()
    expect(await verifySignatures({ event: icp.event, sigs, keys, crypto: p.crypto })).toBe(false)
    expect(p.verified).toHaveLength(0)
  })
}
