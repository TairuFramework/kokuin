import { encodePublicKey } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  signEvent,
  verifyReset,
  verifyRotate,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'

const seed = new Uint8Array(32).fill(1)

async function setup() {
  const inception = await createInception({ seed, profile: 0 })
  return {
    inception,
    did: didFromInception(inception.event),
  }
}

describe('createReset()', () => {
  test('increments the generation and restarts the sequence', async () => {
    const { event } = await createReset({ seed, profile: 0, gen: 1 })
    expect(event.g).toBe(1)
    expect(event.s).toBe(0)
  })

  test('is a rotate variant, not a fourth event type', async () => {
    expect((await createReset({ seed, profile: 0, gen: 1 })).event.t).toBe('rot')
  })

  test('clears the deny set by carrying an empty snapshot', async () => {
    expect((await createReset({ seed, profile: 0, gen: 1 })).event.d).toEqual([])
  })

  test('anchors to the inception, with no reference to any event beyond it', async () => {
    const { inception, did } = await setup()
    const { event } = await createReset({ seed, profile: 0, gen: 1 })
    expect(event.p).toBe(digestOf(inception.event))
    expect(event.i).toBe(did)
  })

  test('is a pure function of (seed, profile, gen) — two blind resets are byte-identical', async () => {
    expect(await createReset({ seed, profile: 0, gen: 1 })).toEqual(
      await createReset({ seed, profile: 0, gen: 1 }),
    )
  })

  test('rejects a generation below 1', async () => {
    await expect(async () => await createReset({ seed, profile: 0, gen: 0 })).rejects.toThrow()
  })
})

describe('verifyReset()', () => {
  test('accepts a reset signed by the committed recovery key', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    expect(await verifyReset({ signed, inception: inception.event })).toBe(true)
  })

  test('rejects a reset signed by any other key — the root always wins the race', async () => {
    const { inception } = await setup()
    const thiefSeed = new Uint8Array(32).fill(9)
    const signed = await createReset({ seed: thiefSeed, profile: 0, gen: 1 })
    expect(await verifyReset({ signed, inception: inception.event })).toBe(false)
  })

  test('rejects a reset that does not increment the generation', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const tampered = { ...signed, event: { ...signed.event, g: 0 } }
    expect(await verifyReset({ signed: tampered, inception: inception.event })).toBe(false)
  })

  test('rejects a reset publishing no key agreement key', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const event = { ...signed.event, ka: [] }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])
    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
  })

  test('rejects a reset whose ka holds a key that is not X-Wing-tagged', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const signingKey = signed.event.k[0]
    if (signingKey === undefined) throw new Error('expected a signing key')
    const event = { ...signed.event, ka: [signingKey] }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])
    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
  })

  test('rejects a reset carrying a deny set but no member list', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const event = { ...signed.event, d: ['did:key:zStillDenied'] }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])
    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
  })

  test('rejects a reset carrying a member list but no deny set', async () => {
    const { inception } = await setup()
    const signed = await createReset({
      seed,
      profile: 0,
      gen: 1,
      snapshot: { members: [], deny: ['did:key:zStillDenied'] },
    })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const { d: _d, ...event } = signed.event
    expect(event.m).toEqual([])
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])
    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
  })

  test('accepts a reset carrying a whole snapshot', async () => {
    const { inception } = await setup()
    const signed = await createReset({
      seed,
      profile: 0,
      gen: 1,
      snapshot: { members: [], deny: ['did:key:zStillDenied'] },
    })
    expect(signed.event.m).toEqual([])
    expect(signed.event.d).toEqual(['did:key:zStillDenied'])
    expect(await verifyReset({ signed, inception: inception.event })).toBe(true)
  })

  test('rejects a reset carrying a seal', async () => {
    const { inception } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const event = { ...signed.event, a: digestOf('an anchored grant') }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])
    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
  })
})

describe('the recovery commitment is fixed at inception', () => {
  const target = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

  test('a rotate carrying `r` is refused, at every position and by both verifiers', async () => {
    const { inception, did } = await setup()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const withRecovery = { ...rot.event, r: digestOf('anything at all') }
    const key = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const forged = {
      event: withRecovery,
      sigs: await signEvent(withRecovery, [
        { alg: 'ML-DSA-65-Ed25519', privateKey: key.privateKey },
      ]),
    }

    expect(
      await verifyRotate({
        signed: forged,
        prior: { digest: digestOf(inception.event), n: inception.event.n },
      }),
    ).toBe(false)
    expect(await foldLog({ did, input: { chain: [inception, forged], events: [] } })).toEqual({
      ok: false,
      reason: 'malformed log',
      index: 0,
    })

    const plain = { ...rot.event }
    const control = {
      event: plain,
      sigs: await signEvent(plain, [{ alg: 'ML-DSA-65-Ed25519', privateKey: key.privateKey }]),
    }
    expect(
      await verifyRotate({
        signed: control,
        prior: { digest: digestOf(inception.event), n: inception.event.n },
      }),
    ).toBe(true)
    expect((await foldLog({ did, input: { chain: [inception, control], events: [] } })).ok).toBe(
      true,
    )
  })

  test('a reset carrying `r` is refused too — it is a rotate body and shares the check', async () => {
    const { inception, did } = await setup()
    const signed = await createReset({ seed, profile: 0, gen: 1 })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    const event = { ...signed.event, r: digestOf('anything at all') }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey },
    ])

    expect(
      await verifyReset({
        signed: { event, sigs, recoveryKey: signed.recoveryKey },
        inception: inception.event,
      }),
    ).toBe(false)
    expect(await verifyReset({ signed, inception: inception.event })).toBe(true)
    expect((await foldLog({ did, input: { chain: [inception, signed], events: [] } })).ok).toBe(
      true,
    )
  })

  test('`KeyState.recovery` is the inception commitment at every position of a mixed log', async () => {
    const { inception, did } = await setup()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const denying = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot.event,
      snapshot: { members: [], deny: [target] },
    })
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const after = await createRotate({
      seed,
      profile: 0,
      did,
      prior: reset.event,
      snapshot: { members: [], deny: [] },
    })

    const result = await foldLog({
      did,
      input: {
        chain: [inception, rot, denying, reset, after],
        events: [],
      },
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.states.map((state) => state.recovery)).toEqual(
      result.states.map(() => inception.event.r),
    )
    const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
    expect(inception.event.r).toBe(
      digestOf(encodePublicKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    )
  })
})
