import { encodePublicKey } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { agreementPath, authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  createInception,
  didFromInception,
  type InceptionEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'

const seedA = new Uint8Array(32).fill(1)
const seedB = new Uint8Array(32).fill(23)

async function twoKeyInception(kt: unknown, nt: unknown, signers: 'both' | 'first') {
  const a = deriveKeyPair({
    seed: seedA,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const aNext = deriveKeyPair({
    seed: seedA,
    path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const b = deriveKeyPair({
    seed: seedB,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const bNext = deriveKeyPair({
    seed: seedB,
    path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const agreement = deriveKeyPair({
    seed: seedA,
    path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })
  const recovery = deriveKeyPair({ seed: seedA, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })

  const event = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [
      encodePublicKey({ publicKey: a.publicKey, alg: 'ML-DSA-65-Ed25519' }),
      encodePublicKey({ publicKey: b.publicKey, alg: 'ML-DSA-65-Ed25519' }),
    ],
    ka: [encodePublicKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [
      digestOf(encodePublicKey({ publicKey: aNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
      digestOf(encodePublicKey({ publicKey: bNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    ],
    kt,
    nt,
    r: digestOf(encodePublicKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
  } as unknown as InceptionEvent

  const keys = signers === 'both' ? [a.privateKey, b.privateKey] : [a.privateKey]
  const signed: SignedEvent<InceptionEvent> = {
    event,
    sigs: await signEvent(
      event,
      keys.map((privateKey) => ({ alg: 'ML-DSA-65-Ed25519', privateKey })),
    ),
  }
  return { signed, did: didFromInception(event) }
}

describe('ATTACK: are the published `kt` / `nt` thresholds enforced at all?', () => {
  test('a two-key controller is refused with one signature', async () => {
    const { signed, did } = await twoKeyInception(1, 1, 'first')
    const r = await foldLog({ did, input: { chain: [signed], events: [] } })
    expect(r.ok).toBe(false)
  })

  test('a two-key controller is refused with both signatures and matching thresholds', async () => {
    const { signed, did } = await twoKeyInception(1, 1, 'both')
    const r = await foldLog({ did, input: { chain: [signed], events: [] } })
    expect(r).toEqual({ ok: false, reason: 'invalid inception', index: 0 })

    const truthful = await twoKeyInception(2, 2, 'both')
    const ok = await foldLog({ did: truthful.did, input: { chain: [truthful.signed], events: [] } })
    expect(ok).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
  })

  test('every impossible threshold is a malformed event on a single-key controller', async () => {
    const inception = await createInception({ seed: seedA, profile: 0 })
    const authority = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    for (const field of ['kt', 'nt'] as const) {
      for (const value of [99, 0, -5, 'banana', null, undefined, '2']) {
        const event = { ...inception.event, [field]: value }
        const signed = {
          event,
          sigs: await signEvent(event, [
            { alg: 'ML-DSA-65-Ed25519', privateKey: authority.privateKey },
          ]),
        }
        const r = await foldLog({
          did: didFromInception(event),
          input: { chain: [signed], events: [] },
        })
        expect(r).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
      }
    }
    expect(
      (
        await foldLog({
          did: didFromInception(inception.event),
          input: { chain: [inception], events: [] },
        })
      ).ok,
    ).toBe(true)
  })

  test('a tampered single-key set is rejected with the DID recomputed', async () => {
    const inception = await createInception({ seed: seedA, profile: 0 })
    const other = await createInception({ seed: seedB, profile: 0 })
    const event = { ...inception.event, k: other.event.k }
    const r = await foldLog({
      did: didFromInception(event),
      input: { chain: [{ ...inception, event }], events: [] },
    })
    expect(r).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
    const authority = deriveKeyPair({
      seed: seedB,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const sigs = await signEvent(event, [
      { alg: 'ML-DSA-65-Ed25519', privateKey: authority.privateKey },
    ])
    expect(
      (
        await foldLog({
          did: didFromInception(event),
          input: { chain: [{ event, sigs }], events: [] },
        })
      ).ok,
    ).toBe(true)
  })
})
