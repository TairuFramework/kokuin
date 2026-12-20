import { encodePublicKey } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  createInception,
  didFromInception,
  type InceptionEvent,
  signEvent,
  verifyInception,
} from '../src/events.js'

const seedA = new Uint8Array(32).fill(1)
const seedB = new Uint8Array(32).fill(2)

describe('createInception()', () => {
  test('is a pure function of seed and profile index', async () => {
    expect(await createInception({ seed: seedA, profile: 0 })).toEqual(
      await createInception({ seed: seedA, profile: 0 }),
    )
  })

  test('contains no timestamp, nonce or label', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    const keys = Object.keys(event).sort()
    expect(keys).toEqual(['crit', 'g', 'k', 'ka', 'kt', 'n', 'nt', 'r', 's', 't', 'v'])
  })

  test('omits `i` from the inception body — the DID is its hash', async () => {
    expect((await createInception({ seed: seedA, profile: 0 })).event.i).toBeUndefined()
  })

  test('starts at generation 0, sequence 0', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    expect(event.g).toBe(0)
    expect(event.s).toBe(0)
  })

  test('has no previous-event digest', async () => {
    expect((await createInception({ seed: seedA, profile: 0 })).event.p).toBeUndefined()
  })

  test('commits next-key digests, not next keys', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    expect(event.n).toHaveLength(1)
    expect(event.n[0]).not.toBe(event.k[0])
  })

  test('commits a recovery key digest', async () => {
    expect((await createInception({ seed: seedA, profile: 0 })).event.r).toMatch(/^z/)
  })

  test('is marked critical — a verifier that cannot read it must not proceed', async () => {
    expect((await createInception({ seed: seedA, profile: 0 })).event.crit).toBe(true)
  })

  test('carries exactly one key agreement key, encoded and tagged like the authority key', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    expect(event.ka).toHaveLength(1)
    expect(event.ka[0]).toMatch(/^z/)
    expect(event.ka[0]).not.toBe(event.k[0])
  })
})

describe('didFromInception()', () => {
  test('regenerates the same DID from the same mnemonic and index', async () => {
    expect(didFromInception((await createInception({ seed: seedA, profile: 0 })).event)).toBe(
      didFromInception((await createInception({ seed: seedA, profile: 0 })).event),
    )
  })

  test('differs per profile index, so profiles are enumerable and distinct', async () => {
    expect(didFromInception((await createInception({ seed: seedA, profile: 0 })).event)).not.toBe(
      didFromInception((await createInception({ seed: seedA, profile: 1 })).event),
    )
  })

  test('differs per seed', async () => {
    expect(didFromInception((await createInception({ seed: seedA, profile: 0 })).event)).not.toBe(
      didFromInception((await createInception({ seed: seedB, profile: 0 })).event),
    )
  })

  test('carries no version segment', async () => {
    const did = didFromInception((await createInception({ seed: seedA, profile: 0 })).event)
    expect(did).toMatch(/^did:kokuin:z[1-9A-HJ-NP-Za-km-z]+$/)
    expect(did.split(':')).toHaveLength(3)
  })
})

describe('verifyInception()', () => {
  test('accepts a self-consistent inception', async () => {
    const signed = await createInception({ seed: seedA, profile: 0 })
    expect(await verifyInception({ signed, did: didFromInception(signed.event) })).toBe(true)
  })

  test('rejects a DID that is not the hash of the event', async () => {
    const signed = await createInception({ seed: seedA, profile: 0 })
    const other = didFromInception((await createInception({ seed: seedA, profile: 1 })).event)
    expect(await verifyInception({ signed, did: other })).toBe(false)
  })

  test('rejects a tampered key set', async () => {
    const signed = await createInception({ seed: seedA, profile: 0 })
    const did = didFromInception(signed.event)
    const tampered = { ...signed, event: { ...signed.event, k: ['zBOGUS'] } }
    expect(await verifyInception({ signed: tampered, did })).toBe(false)
  })

  test('rejects a bad signature', async () => {
    const signed = await createInception({ seed: seedA, profile: 0 })
    const did = didFromInception(signed.event)
    expect(await verifyInception({ signed: { ...signed, sigs: ['zzz'] }, did })).toBe(false)
  })

  async function resign(event: InceptionEvent) {
    const current = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    return {
      event,
      sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }]),
      did: didFromInception(event),
    }
  }

  test('rejects an inception publishing no key agreement key', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    const { did, ...tampered } = await resign({ ...event, ka: [] })
    expect(await verifyInception({ signed: tampered, did })).toBe(false)
  })

  test('rejects an inception whose ka holds a key that is not X-Wing-tagged', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    const signingKey = event.k[0]
    if (signingKey === undefined) throw new Error('expected a signing key')
    const { did, ...tampered } = await resign({ ...event, ka: [signingKey] })
    expect(await verifyInception({ signed: tampered, did })).toBe(false)
  })

  for (const [label, patch] of [
    ['a string generation', { g: '0' }],
    ['an object generation', { g: {} }],
    ['an absent generation', { g: undefined }],
    ['a non-zero generation', { g: 1 }],
    ['a non-zero sequence', { s: 1 }],
    ['a fractional sequence', { s: 0.5 }],
    ['an absent sequence', { s: undefined }],
  ] as Array<[string, Record<string, unknown>]>) {
    test(`rejects an inception with ${label}`, async () => {
      const { event } = await createInception({ seed: seedA, profile: 0 })
      const { did, ...tampered } = await resign({ ...event, ...patch } as InceptionEvent)
      expect(await verifyInception({ signed: tampered, did })).toBe(false)
    })
  }

  test('rejects an inception whose ka holds an untagged or malformed value', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    const { did, ...tampered } = await resign({ ...event, ka: ['zBOGUS'] })
    expect(await verifyInception({ signed: tampered, did })).toBe(false)
  })

  test('rejects an inception whose k holds an X-Wing-tagged key rather than EdDSA', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    const current = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'X-Wing',
    })
    const { did, ...tampered } = await resign({
      ...event,
      k: [encodePublicKey({ publicKey: current.publicKey, alg: 'X-Wing' })],
    })
    expect(await verifyInception({ signed: tampered, did })).toBe(false)
  })
})

describe('the published thresholds mean what the fold enforces', () => {
  async function inceptionWith(patch: Record<string, unknown>) {
    const base = await createInception({ seed: seedA, profile: 0 })
    const event = { ...base.event, ...patch } as unknown as InceptionEvent
    const current = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const signed = {
      event,
      sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }]),
    }
    return { signed, did: didFromInception(event) }
  }

  test('the generator publishes the enforced thresholds', async () => {
    const { event } = await createInception({ seed: seedA, profile: 0 })
    expect(event.kt).toBe(event.k.length)
    expect(event.nt).toBe(event.n.length)
  })

  for (const kt of [0, 2, 99, -1, '1', null, undefined, true]) {
    test(`an inception declaring kt=${JSON.stringify(kt)} over one key is rejected`, async () => {
      const { signed, did } = await inceptionWith({ kt })
      expect(await verifyInception({ signed, did })).toBe(false)
    })
  }

  for (const nt of [0, 2, 99, '1', null, undefined]) {
    test(`an inception declaring nt=${JSON.stringify(nt)} over one commitment is rejected`, async () => {
      const { signed, did } = await inceptionWith({ nt })
      expect(await verifyInception({ signed, did })).toBe(false)
    })
  }

  test('control: the same re-signing path with truthful thresholds verifies', async () => {
    const { signed, did } = await inceptionWith({ kt: 1, nt: 1 })
    expect(await verifyInception({ signed, did })).toBe(true)
  })
})
