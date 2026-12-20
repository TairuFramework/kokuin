import { encodePublicKey } from '@kokuin/token'
import { describe, expect, test, vi } from 'vitest'

import { canonicalBytes, digestOf } from '../src/canonical.js'
import * as derivation from '../src/derivation.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import type { EventCommon, InceptionEvent, RotateEvent } from '../src/events.js'
import {
  createInception,
  createRotate,
  didFromInception,
  type SignedEvent,
  signEvent,
  verifyRotate,
  verifySignatures,
} from '../src/events.js'
import { foldLog, keyStateAt } from '../src/fold.js'

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(1)

async function setup() {
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  return { inception, did, priorDigest: digestOf(inception.event) }
}

describe('createRotate()', () => {
  test('advances the sequence and keeps the generation', async () => {
    const { inception, did } = await setup()
    const { event } = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(event.s).toBe(1)
    expect(event.g).toBe(0)
  })

  test('names the DID explicitly, unlike inception', async () => {
    const { inception, did } = await setup()
    expect(
      (
        await createRotate({
          seed,
          profile: 0,
          did,
          prior: inception.event,
          snapshot: { members: [], deny: [] },
        })
      ).event.i,
    ).toBe(did)
  })

  test('chains to the previous event by digest', async () => {
    const { inception, did, priorDigest } = await setup()
    expect(
      (
        await createRotate({
          seed,
          profile: 0,
          did,
          prior: inception.event,
          snapshot: { members: [], deny: [] },
        })
      ).event.p,
    ).toBe(priorDigest)
  })

  test('reveals the keys the prior event pre-committed', async () => {
    const { inception, did } = await setup()
    const { event } = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(digestOf(event.k[0])).toBe(inception.event.n[0])
  })

  test('is reproducible from the seed when it carries no optional fields', async () => {
    const { inception, did } = await setup()
    expect(
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        snapshot: { members: [], deny: [] },
      }),
    ).toEqual(
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        snapshot: { members: [], deny: [] },
      }),
    )
  })

  test('carries a seal when one is given', async () => {
    const { inception, did } = await setup()
    const seal = digestOf({ grant: 'management' })
    expect(
      (
        await createRotate({
          seed,
          profile: 0,
          did,
          prior: inception.event,
          seal,
          snapshot: { members: [], deny: [] },
        })
      ).event.a,
    ).toBe(seal)
  })

  test('carries the state snapshot it is given, as `m` and `d`', async () => {
    const { inception, did } = await setup()
    const deny = ['did:key:zStolen']
    const { event } = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny },
    })
    expect(event.d).toEqual(deny)
    expect(event.m).toEqual([])
  })

  test('a rotate chained onto a rotate reveals the key the log pre-committed, at its own `s`', async () => {
    const { inception, did } = await setup()
    const log: Array<SignedEvent> = [inception]
    let prior: EventCommon = inception.event
    for (let i = 0; i < 4; i++) {
      const rot = await createRotate({
        seed,
        profile: 0,
        did,
        prior,
        snapshot: { members: [], deny: [] },
      })
      log.push(rot)
      prior = rot.event
    }
    const result = await foldLog({ did, input: { chain: log, events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.states.map((state) => state.keySeq)).toEqual([0, 1, 2, 3, 4])
    expect(result.states.map((state) => state.seq)).toEqual([0, 1, 2, 3, 4])
    expect(keyStateAt({ result, position: 4 })?.keys).toEqual([
      encodePublicKey({
        publicKey: deriveKeyPair({
          seed,
          path: authorityPath({ profile: 0, gen: 0, seq: 4 }),
          alg: 'ML-DSA-65-Ed25519',
        }).publicKey,
        alg: 'ML-DSA-65-Ed25519',
      }),
    ])
  })
})

describe('verifyRotate()', () => {
  test('accepts a rotate signed by the pre-committed next keys', async () => {
    const { inception, did, priorDigest } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(
      await verifyRotate({ signed, prior: { digest: priorDigest, n: inception.event.n } }),
    ).toBe(true)
  })

  test('rejects a rotate whose keys were not pre-committed — a stolen peer cannot rotate', async () => {
    const { inception, did, priorDigest } = await setup()
    const other = new Uint8Array(32).fill(9)
    const foreign = await createInception({ seed: other, profile: 0 })
    const current = deriveKeyPair({
      seed: other,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const event: RotateEvent = {
      v: 1,
      t: 'rot',
      i: did,
      g: 0,
      s: 1,
      p: priorDigest,
      crit: true,
      k: [encodePublicKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })],
      ka: foreign.event.ka,
      n: foreign.event.n,
      kt: 1,
      nt: 1,
      m: [],
      d: [],
    }
    const signed = {
      event,
      sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }]),
    }
    expect(await verifySignatures({ event, sigs: signed.sigs, keys: event.k })).toBe(true)
    expect(
      await verifyRotate({
        signed,
        prior: { digest: priorDigest, n: event.k.map((key) => digestOf(key)) },
      }),
    ).toBe(true)
    expect(await foldLog({ did, input: { chain: [inception, signed], events: [] } })).toEqual({
      ok: false,
      reason: 'invalid rotate',
      index: 1,
    })
    expect(
      await verifyRotate({ signed, prior: { digest: priorDigest, n: inception.event.n } }),
    ).toBe(false)
  })

  test('rejects a rotate that does not chain to the prior digest', async () => {
    const { inception, did } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(
      await verifyRotate({
        signed,
        prior: { digest: digestOf({ other: true }), n: inception.event.n },
      }),
    ).toBe(false)
  })

  test('rejects a tampered state snapshot — both halves are covered by the signature', async () => {
    const { inception, did, priorDigest } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const injected = { did: 'did:key:zInjected', key: 'zInjected', add: 'zAdd', lease: 1 }
    for (const patch of [{ d: ['did:key:zInjected'] }, { m: [injected] }]) {
      const tampered = { ...signed, event: { ...signed.event, ...patch } }
      expect(
        await verifyRotate({
          signed: tampered,
          prior: { digest: priorDigest, n: inception.event.n },
        }),
      ).toBe(false)
    }
    expect(
      await verifyRotate({ signed, prior: { digest: priorDigest, n: inception.event.n } }),
    ).toBe(true)
  })

  test('rejects a key presented as an authority key when it is X-Wing-tagged, not EdDSA', async () => {
    const { inception, did } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const current = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const event = {
      ...signed.event,
      k: signed.event.ka,
    }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey },
    ])
    expect(await verifySignatures({ event, sigs, keys: event.k })).toBe(false)
  })

  test('rejects a rotate publishing no key agreement key', async () => {
    const { inception, did, priorDigest } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const current = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const event = { ...signed.event, ka: [] }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey },
    ])
    expect(
      await verifyRotate({
        signed: { event, sigs },
        prior: { digest: priorDigest, n: inception.event.n },
      }),
    ).toBe(false)
  })

  test('rejects a rotate whose ka holds a key that is not X-Wing-tagged', async () => {
    const { inception, did, priorDigest } = await setup()
    const signed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const current = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const event = { ...signed.event, ka: [at(signed.event.k, 0)] }
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey },
    ])
    expect(
      await verifyRotate({
        signed: { event, sigs },
        prior: { digest: priorDigest, n: inception.event.n },
      }),
    ).toBe(false)
  })
})

describe('createRotate() refuses to emit an event the fold would reject', () => {
  const snapshot = { members: [], deny: [] }

  test('a prior that commits no key is refused', async () => {
    const { inception } = await setup()
    const { n: _n, ...uncommitted } = inception.event
    await expect(
      async () =>
        await createRotate({
          seed,
          profile: 0,
          did: didFromInception(uncommitted as InceptionEvent),
          prior: uncommitted,
          snapshot,
        }),
    ).rejects.toThrow(/pre-commits no key/)
  })

  test('a prior committing a key other than the one derived at its next position is refused', async () => {
    const { inception, did } = await setup()
    const elsewhere = { ...inception.event, n: [digestOf('a key nothing derives')] }
    await expect(
      async () =>
        await createRotate({
          seed,
          profile: 0,
          did: didFromInception(elsewhere),
          prior: elsewhere,
          snapshot,
        }),
    ).rejects.toThrow(/pre-committed/)
    const good = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot,
    })
    expect((await foldLog({ did, input: { chain: [inception, good], events: [] } })).ok).toBe(true)
  })

  test.each(['seed', 'profile'] as const)('refuses a wrong %s at creation', async (wrong) => {
    const { inception, did } = await setup()
    await expect(
      createRotate({
        seed: wrong === 'seed' ? new Uint8Array(32).fill(9) : seed,
        profile: wrong === 'profile' ? 1 : 0,
        did,
        prior: inception.event,
        snapshot,
      }),
    ).rejects.toThrow(/pre-committed/)
  })

  test.each(['inception', 'rotation'] as const)(
    'refuses a prior %s of another log without deriving keys',
    async (kind) => {
      const { did } = await setup()
      const other = await createInception({ seed, profile: 1 })
      const prior =
        kind === 'inception'
          ? other.event
          : (
              await createRotate({
                seed,
                profile: 1,
                did: didFromInception(other.event),
                prior: other.event,
                snapshot,
              })
            ).event
      const pairs = vi.spyOn(derivation, 'deriveKeyPair')
      try {
        await expect(createRotate({ seed, profile: 0, did, prior, snapshot })).rejects.toThrow(
          /prior.*DID/,
        )
        expect(pairs).not.toHaveBeenCalled()
      } finally {
        pairs.mockRestore()
      }
    },
  )

  test('refuses an inception prior without k', async () => {
    const { inception, did } = await setup()
    const { k: _k, ...prior } = inception.event
    await expect(createRotate({ seed, profile: 0, did, prior, snapshot })).rejects.toThrow(
      /prior.*DID/,
    )
  })

  test.each([undefined, [], ['one', 'two']].map((n) => ({ n })))(
    'refuses a rotation prior without exactly one commitment: $n',
    async ({ n }) => {
      const { inception, did } = await setup()
      const rotation = await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        snapshot,
      })
      const prior = { ...rotation.event, n }
      await expect(createRotate({ seed, profile: 0, did, prior, snapshot })).rejects.toThrow(
        /pre-commits/,
      )
    },
  )
})

describe('a rotate`s thresholds and seal are checked', () => {
  async function rotateWith(patch: Record<string, unknown>) {
    const { inception, did, priorDigest } = await setup()
    const base = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const event = { ...base.event, ...patch } as unknown as RotateEvent
    const key = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    return {
      signed: {
        event,
        sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: key.privateKey }]),
      },
      prior: { digest: priorDigest, n: inception.event.n },
      did,
      inception,
    }
  }

  for (const patch of [
    { kt: 0 },
    { kt: 2 },
    { kt: '1' },
    { kt: null },
    { kt: undefined },
    { nt: 0 },
    { nt: 2 },
    { nt: null },
    { a: 42 },
    { a: {} },
    { a: ['zAbc'] },
    { a: true },
  ]) {
    test(`a rotate carrying ${JSON.stringify(patch)} is rejected`, async () => {
      const { signed, prior, did, inception } = await rotateWith(patch)
      expect(await verifyRotate({ signed, prior })).toBe(false)
      expect(await foldLog({ did, input: { chain: [inception, signed], events: [] } })).toEqual({
        ok: false,
        reason: 'invalid rotate',
        index: 1,
      })
    })
  }

  test('control: a well-formed seal is carried through, and an absent one is not `null`', async () => {
    const { signed, prior, did, inception } = await rotateWith({ a: 'zSomeExternalDigest' })
    expect(await verifyRotate({ signed, prior })).toBe(true)
    expect((await foldLog({ did, input: { chain: [inception, signed], events: [] } })).ok).toBe(
      true,
    )

    const sealed = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      seal: 'zSomeExternalDigest',
      snapshot: { members: [], deny: [] },
    })
    expect(sealed.event.a).toBe('zSomeExternalDigest')
    const plain = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    expect(plain.event.a).toBeUndefined()
    expect(new TextDecoder().decode(canonicalBytes(plain.event))).not.toContain('"a"')
  })
})
