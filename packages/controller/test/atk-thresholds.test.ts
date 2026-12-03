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

/**
 * A hand-built inception publishing two authority keys, with `kt`/`nt` under test. An inception is
 * self-certifying, so any body an attacker (or an implementer) writes is a valid log for the DID it
 * hashes to — which is exactly why the published thresholds have to mean something.
 */
async function twoKeyInception(kt: unknown, nt: unknown, signers: 'both' | 'first') {
  const a = deriveKeyPair({
    seed: seedA,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'EdDSA',
  })
  const aNext = deriveKeyPair({
    seed: seedA,
    path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'EdDSA',
  })
  const b = deriveKeyPair({
    seed: seedB,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'EdDSA',
  })
  const bNext = deriveKeyPair({
    seed: seedB,
    path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'EdDSA',
  })
  const agreement = deriveKeyPair({
    seed: seedA,
    path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'X25519',
  })
  const recovery = deriveKeyPair({ seed: seedA, path: recoveryPath(0), alg: 'EdDSA' })

  const event = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [
      encodeKey({ publicKey: a.publicKey, alg: 'EdDSA' }),
      encodeKey({ publicKey: b.publicKey, alg: 'EdDSA' }),
    ],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X25519' })],
    n: [
      digestOf(encodeKey({ publicKey: aNext.publicKey, alg: 'EdDSA' })),
      digestOf(encodeKey({ publicKey: bNext.publicKey, alg: 'EdDSA' })),
    ],
    kt,
    nt,
    r: digestOf(encodeKey({ publicKey: recovery.publicKey, alg: 'EdDSA' })),
  } as unknown as InceptionEvent

  const keys = signers === 'both' ? [a.privateKey, b.privateKey] : [a.privateKey]
  const signed: SignedEvent<InceptionEvent> = {
    event,
    sigs: await signEvent(
      event,
      keys.map((privateKey) => ({ alg: 'EdDSA', privateKey })),
    ),
  }
  return { signed, did: didFromInception(event) }
}

// CLOSED. `kt` and `nt` are now checked against what the fold actually enforces — n-of-n, since
// `verifySignatures` demands one valid signature per published key and `verifyRotate` demands every
// committed key be revealed and sign. So `kt` must equal `k.length` and `nt` must equal `n.length`,
// and anything else is a malformed event rather than a policy nobody honours. Constructions below
// are byte-for-byte what they were; ROW 2 and ROW 3 asserted the old acceptance and now assert the
// rejection, and ROW 2 gains the control that a *truthful* threshold on the same body still folds.
describe('ATTACK: are the published `kt` / `nt` thresholds enforced at all?', () => {
  test('ROW 1: a 2-key set declaring `kt: 1` still demands BOTH signatures (fail-closed)', async () => {
    const { signed, did } = await twoKeyInception(1, 1, 'first')
    const r = await foldLog({ did, input: { chain: [signed], events: [] } })
    expect(r.ok).toBe(false)
  })

  test('ROW 2 (closed): both signatures are not enough — `kt: 1` over 2 keys is a lie', async () => {
    const { signed, did } = await twoKeyInception(1, 1, 'both')
    const r = await foldLog({ did, input: { chain: [signed], events: [] } })
    expect(r).toEqual({ ok: false, reason: 'invalid inception', index: 0 })

    // ROW 2 control: the identical body with the truthful thresholds, signed the same way. It
    // folds — so what ROW 1 and ROW 2 reject is the declaration, not the two-key shape.
    const truthful = await twoKeyInception(2, 2, 'both')
    const ok = await foldLog({ did: truthful.did, input: { chain: [truthful.signed], events: [] } })
    expect(ok.ok).toBe(true)
    if (!ok.ok) return
    const state = ok.states[0]
    if (state === undefined) throw new Error('expected an inception state')
    expect(state.keys.length).toBe(2)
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
    // ROW 3 control: an absent member is refused too — the check is `===` against the set size, so
    // `undefined` is not quietly coerced, and neither is the string `"2"`.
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
