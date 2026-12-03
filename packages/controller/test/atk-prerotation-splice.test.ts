import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type RotateEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { encodeKey } from '../src/keys.js'
import { resolveBranches } from '../src/supersede.js'

const seedA = new Uint8Array(32).fill(1)
const seedB = new Uint8Array(32).fill(2)
const thiefSeed = new Uint8Array(32).fill(66)
const victim = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function build(seed: Uint8Array) {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  return { icp, did }
}

describe('pre-rotation bypass attempts', async () => {
  const { icp, did } = await build(seedA)

  test('a rotate revealing a key that was never committed is refused', async () => {
    const honest = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const thief = deriveKeyPair({
      seed: thiefSeed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'EdDSA',
    })
    const body: RotateEvent = {
      ...honest.event,
      k: [encodeKey({ publicKey: thief.publicKey, alg: 'EdDSA' })],
    }
    const forged: SignedEvent<RotateEvent> = {
      event: body,
      sigs: await signEvent(
        body,
        [thief.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }
    // The signature is VALID over these bytes and matches the key the event publishes — the only
    // thing wrong is that `n` never committed it.
    expect((await foldLog({ did, input: { chain: [icp, forged], events: [] } })).ok).toBe(false)
    // CONTROL: the honest rotate, same position, same shape.
    expect((await foldLog({ did, input: { chain: [icp, honest], events: [] } })).ok).toBe(true)
  })

  test('a rotate re-revealing the CURRENT key (no rotation at all) is refused', async () => {
    const honest = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const current = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const body: RotateEvent = { ...honest.event, k: [...icp.event.k] }
    const forged: SignedEvent<RotateEvent> = {
      event: body,
      sigs: await signEvent(
        body,
        [current.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }
    expect((await foldLog({ did, input: { chain: [icp, forged], events: [] } })).ok).toBe(false)
  })

  test('the commitment cannot be satisfied by a differently-encoded spelling of the same key', async () => {
    // `n` commits `digestOf(<the multibase string>)`, so the encoding is part of the commitment.
    const honest = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const spelled = honest.event.k[0]
    if (spelled === undefined) throw new Error('expected a rotated key')
    expect(digestOf(spelled)).toBe(icp.event.n[0])
    expect(digestOf(spelled.toUpperCase())).not.toBe(icp.event.n[0])
  })

  test('a rotate padding `k`/`n` to smuggle an extra key in is refused', async () => {
    const honest = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const thief = deriveKeyPair({
      seed: thiefSeed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const thiefKey = encodeKey({ publicKey: thief.publicKey, alg: 'EdDSA' })
    const body: RotateEvent = { ...honest.event, k: [...honest.event.k, thiefKey] }
    const revealed = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'EdDSA',
    })
    const forged: SignedEvent<RotateEvent> = {
      event: body,
      sigs: await signEvent(
        body,
        [revealed.privateKey, thief.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }
    expect((await foldLog({ did, input: { chain: [icp, forged], events: [] } })).ok).toBe(false)
  })
})

describe('splicing, truncation, replay', () => {
  test("an event from another DID's log is refused by the `i` check", async () => {
    const a = await build(seedA)
    const b = await build(seedB)
    const foreignRotate = await createRotate({
      seed: seedB,
      profile: 0,
      did: b.did,
      prior: b.icp.event,
      snapshot: { members: [], deny: [] },
    })
    expect(
      (await foldLog({ did: a.did, input: { chain: [a.icp, foreignRotate], events: [] } })).ok,
    ).toBe(false)
  })

  test("another DID's reset, relabelled with our `i`, is refused (anchor + recovery)", async () => {
    const a = await build(seedA)
    const foreignReset = await createReset({ seed: seedB, profile: 0, gen: 1 })
    const relabelled: SignedEvent<RotateEvent> = {
      ...foreignReset,
      event: { ...foreignReset.event, i: a.did, p: digestOf(a.icp.event) },
    }
    expect(
      (await foldLog({ did: a.did, input: { chain: [a.icp, relabelled], events: [] } })).ok,
    ).toBe(false)
  })

  test('a rotate replayed at a later position is refused', async () => {
    const { icp, did } = await build(seedA)
    const rot1 = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const rot2 = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: rot1.event,
      snapshot: { members: [], deny: [victim] },
    })
    expect((await foldLog({ did, input: { chain: [icp, rot1, rot2], events: [] } })).ok).toBe(true)
    expect((await foldLog({ did, input: { chain: [icp, rot1, rot1], events: [] } })).ok).toBe(false)
    expect((await foldLog({ did, input: { chain: [icp, rot2], events: [] } })).ok).toBe(false)
  })

  test('reordering two valid events is refused', async () => {
    const { icp, did } = await build(seedA)
    const rot = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const next = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: rot.event,
      snapshot: { members: [], deny: [victim] },
    })
    expect((await foldLog({ did, input: { chain: [icp, rot, next], events: [] } })).ok).toBe(true)
    expect((await foldLog({ did, input: { chain: [icp, next, rot], events: [] } })).ok).toBe(false)
  })

  test('a prefix truncation folds (by design) but loses branch selection on (gen, seq)', async () => {
    const { icp, did } = await build(seedA)
    const rot = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const denying = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: rot.event,
      snapshot: { members: [], deny: [victim] },
    })
    const honest = [icp, rot, denying]
    expect((await foldLog({ did, input: { chain: [icp], events: [] } })).ok).toBe(true)
    const r = await resolveBranches({ did, chains: [[icp], honest] })
    expect(r.ok && r.winner).toBe(honest)
  })
})

describe('superseding recovery abuse', () => {
  test('a stolen CURRENT key extends the root chain with nothing, so the owner rotate wins outright', async () => {
    const { icp, did } = await build(seedA)
    // The chain holds only `icp`/`rot`, and a rotate must reveal the pre-committed key: the only
    // other thing a current-key holder can sign is an event of a type the chain does not carry.
    const current = deriveKeyPair({
      seed: seedA,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const revokeBody = {
      v: 1,
      t: 'rev',
      i: did,
      g: 0,
      s: 1,
      p: digestOf(icp.event),
      crit: true,
      x: victim,
    }
    const thiefRevoke = {
      event: revokeBody,
      sigs: await signEvent(
        revokeBody as never,
        [current.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    } as unknown as SignedEvent
    expect((await foldLog({ did, input: { chain: [icp, thiefRevoke], events: [] } })).ok).toBe(
      false,
    )
    const ownerRotate = await createRotate({
      seed: seedA,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    for (const order of [
      [
        [icp, thiefRevoke],
        [icp, ownerRotate],
      ],
      [
        [icp, ownerRotate],
        [icp, thiefRevoke],
      ],
    ]) {
      const r = await resolveBranches({ did, chains: order })
      expect(r.ok && r.winner[1]).toBe(ownerRotate)
    }
  })

  test('a reset cannot resurrect an older generation: a lower `g` never outranks a higher one', async () => {
    const { icp, did } = await build(seedA)
    const reset1 = await createReset({ seed: seedA, profile: 0, gen: 1 })
    const reset2 = await createReset({ seed: seedA, profile: 0, gen: 2 })
    const r = await resolveBranches({
      did,
      chains: [
        [icp, reset2],
        [icp, reset1],
      ],
    })
    expect(r.ok && r.winner[1]?.event.g).toBe(2)
    // And replaying the lower reset after the higher one does not fold.
    expect((await foldLog({ did, input: { chain: [icp, reset2, reset1], events: [] } })).ok).toBe(
      false,
    )
  })

  test('a reset a non-root forges is refused — the recovery key is unpublished', async () => {
    const { icp, did } = await build(seedA)
    const honest = await createReset({ seed: seedA, profile: 0, gen: 1 })
    const thief = deriveKeyPair({
      seed: thiefSeed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const forged: SignedEvent<RotateEvent> = {
      event: honest.event,
      sigs: await signEvent(
        honest.event,
        [thief.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
      recoveryKey: encodeKey({ publicKey: thief.publicKey, alg: 'EdDSA' }),
    }
    expect((await foldLog({ did, input: { chain: [icp, forged], events: [] } })).ok).toBe(false)
    // CONTROL: identical body, the real recovery key.
    expect((await foldLog({ did, input: { chain: [icp, honest], events: [] } })).ok).toBe(true)
  })

  test('a reset revealing the right recovery key but a forged signature is refused', async () => {
    const { icp, did } = await build(seedA)
    const honest = await createReset({ seed: seedA, profile: 0, gen: 1 })
    const thief = deriveKeyPair({
      seed: thiefSeed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    // The revealed key matches `inception.r`; only the signature is somebody else's.
    const forged: SignedEvent<RotateEvent> = {
      event: honest.event,
      sigs: await signEvent(
        honest.event,
        [thief.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
      recoveryKey: honest.recoveryKey,
    }
    expect((await foldLog({ did, input: { chain: [icp, forged], events: [] } })).ok).toBe(false)
  })
})

describe('self-certification', () => {
  test('a log whose inception is not the one the DID hashes is refused', async () => {
    const a = await build(seedA)
    const b = await build(seedB)
    expect((await foldLog({ did: a.did, input: { chain: [b.icp], events: [] } })).ok).toBe(false)
  })

  test('mutating any inception member changes the DID, so no two bodies share one', async () => {
    const { icp } = await build(seedA)
    const variants: Array<[string, unknown]> = [
      ['g', 1],
      ['s', 1],
      ['kt', 2],
      ['nt', 2],
      ['crit', false],
      ['v', 2],
    ]
    const seen = new Set([didFromInception(icp.event)])
    for (const [field, value] of variants) {
      const d = didFromInception({ ...icp.event, [field]: value })
      expect(seen.has(d)).toBe(false)
      seen.add(d)
    }
  })

  test('an undefined-valued member is dropped, so it names the same DID (no wire difference)', async () => {
    const { icp } = await build(seedA)
    const withUndefined = { ...icp.event, extra: undefined } as never
    expect(didFromInception(withUndefined)).toBe(didFromInception(icp.event))
  })

  test('`__proto__` off the wire is covered by the digest and pollutes nothing', () => {
    const parsed = JSON.parse('{"a":1,"__proto__":{"polluted":true}}')
    expect(digestOf(parsed)).not.toBe(digestOf({ a: 1 }))
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
  })

  test('unicode: distinct strings never share a canonical form', () => {
    const composed = 'é'
    const precomposed = 'é'
    expect(digestOf(composed)).not.toBe(digestOf(precomposed))
    expect(digestOf({ b: 1, a: 2 })).toBe(digestOf({ a: 2, b: 1 }))
  })
})
