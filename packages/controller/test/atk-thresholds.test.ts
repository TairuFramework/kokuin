import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { agreementPath, authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  didFromInception,
  type InceptionEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { encodeKey } from '../src/keys.js'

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
      encodeKey({ publicKey: a.publicKey, alg: 'ML-DSA-65-Ed25519' }),
      encodeKey({ publicKey: b.publicKey, alg: 'ML-DSA-65-Ed25519' }),
    ],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [
      digestOf(encodeKey({ publicKey: aNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
      digestOf(encodeKey({ publicKey: bNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    ],
    kt,
    nt,
    r: digestOf(encodeKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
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

  test('ROW 3 (closed): every impossible threshold is now a malformed event', async () => {
    for (const [kt, nt] of [
      [99, 99],
      [0, 0],
      [-5, -5],
      ['banana', 'banana'],
      [null, null],
    ] as Array<[unknown, unknown]>) {
      const { signed, did } = await twoKeyInception(kt, nt, 'both')
      const r = await foldLog({ did, input: { chain: [signed], events: [] } })
      expect(r).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
    }
    for (const kt of [undefined, '2'] as Array<unknown>) {
      const { signed, did } = await twoKeyInception(kt, 2, 'both')
      const r = await foldLog({ did, input: { chain: [signed], events: [] } })
      expect(r.ok).toBe(false)
    }
  })

  test('ROW 4 (control: the fold DOES read `k`): a tampered key set is rejected', async () => {
    const { signed, did } = await twoKeyInception(1, 1, 'both')
    const firstKey = signed.event.k[0]
    if (firstKey === undefined) throw new Error('expected a signing key')
    const tampered: SignedEvent<InceptionEvent> = {
      ...signed,
      event: { ...signed.event, k: [firstKey] },
    }
    const r = await foldLog({ did, input: { chain: [tampered], events: [] } })
    expect(r.ok).toBe(false)
  })
})
