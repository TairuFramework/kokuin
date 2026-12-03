import { describe, expect, test } from 'vitest'

import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { foldLog, keyStateAt } from '../src/fold.js'
import { encodeKey } from '../src/keys.js'

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(1)
const stolen = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
/** The key an inception establishes: gen 0, derivation index 0. */
const authorityKey = deriveKeyPair({
  seed,
  path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
  alg: 'EdDSA',
})

async function build() {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const rot = await createRotate({
    seed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  // A settlement on top of it: the second rotate's snapshot denies the stolen device.
  const denying = await settle(did, rot.event, [stolen])
  return { did, icp, rot, denying }
}

async function settle(did: string, prior: SignedEvent['event'], deny: Array<string>) {
  return await createRotate({
    seed,
    profile: 0,
    did,
    prior,
    snapshot: { members: [], deny },
  })
}

describe('foldLog()', () => {
  test('folds inception alone', async () => {
    const { did, icp } = await build()
    const result = await foldLog({ did, input: { chain: [icp], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 0).keys).toEqual(icp.event.k)
    expect(at(result.states, 0).gen).toBe(0)
    expect(at(result.states, 0).seq).toBe(0)
  })

  test('an inception publishing any position but (0, 0) does not fold', async () => {
    // An inception is self-certifying: the DID is the hash of the body, so a body with any `s` was
    // once a valid log for the DID it hashes to, folding to a state at `seq` 3 whose derivation
    // index was still 0. Every inception this package builds is at (0, 0), so nothing else is one:
    // `verifyInception` refuses it, and `keySeq` and `seq` never disagree at the inception.
    const event = { ...(await createInception({ seed, profile: 0 })).event, s: 3 }
    const forgedDID = didFromInception(event)
    const forged = {
      event,
      sigs: await signEvent(
        event,
        [authorityKey.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }

    const result = await foldLog({ did: forgedDID, input: { chain: [forged], events: [] } })
    expect(result).toEqual({ ok: false, reason: 'invalid inception', index: 0 })

    const { did, icp } = await build()
    const genuine = await foldLog({ did, input: { chain: [icp], events: [] } })
    expect(genuine.ok).toBe(true)
    if (!genuine.ok) return
    expect(at(genuine.states, 0).keySeq).toBe(0)
    // The index really does name the published key, which is what the identity derives from.
    expect(at(genuine.states, 0).keys).toEqual([
      encodeKey({ publicKey: authorityKey.publicKey, alg: 'EdDSA' }),
    ])
  })

  test('applies a rotate, replacing the key set', async () => {
    const { did, icp, rot } = await build()
    const result = await foldLog({ did, input: { chain: [icp, rot], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 1).keys).toEqual(rot.event.k)
    expect(at(result.states, 1).keys).not.toEqual(icp.event.k)
  })

  test('a rotate replaces the deny set with its snapshot', async () => {
    const { did, icp, rot, denying } = await build()
    const result = await foldLog({ did, input: { chain: [icp, rot, denying], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect([...at(result.states, 2).deny]).toEqual([stolen])
    expect(at(result.states, 2).keys).toEqual(denying.event.k)
    // And the next settlement replaces it again: nothing before a rotate contributes.
    const cleared = await settle(did, denying.event, [])
    const after = await foldLog({
      did,
      input: { chain: [icp, rot, denying, cleared], events: [] },
    })
    expect(after.ok && at(after.states, 3).deny.size).toBe(0)
  })

  test('rejects a log whose first event is not an inception', async () => {
    const { did, rot } = await build()
    const result = await foldLog({ did, input: { chain: [rot], events: [] } })
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.reason).toMatch(/inception/)
  })

  test('rejects an inception whose hash is not the DID', async () => {
    const { icp } = await build()
    const result = await foldLog({ did: 'did:kokuin:zWRONG', input: { chain: [icp], events: [] } })
    expect(result.ok).toBe(false)
  })

  test('rejects a sequence gap', async () => {
    const { did, icp, rot } = await build()
    const gapped = { ...rot, event: { ...rot.event, s: 5 } }
    const result = await foldLog({ did, input: { chain: [icp, gapped], events: [] } })
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.index).toBe(1)
  })

  test('rejects an event that does not chain to the previous digest', async () => {
    const { did, icp, rot } = await build()
    const orphan = { ...rot, event: { ...rot.event, p: 'zNOTTHEPRIOR' } }
    const result = await foldLog({ did, input: { chain: [icp, orphan], events: [] } })
    expect(result.ok).toBe(false)
  })

  test('a reset increments the generation and clears the deny set', async () => {
    const { did, icp, rot, denying } = await build()
    // Anchored to the inception, not to the head.
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const result = await foldLog({
      did,
      input: { chain: [icp, rot, denying, reset], events: [] },
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 3).gen).toBe(1)
    expect(at(result.states, 3).seq).toBe(0)
    expect(at(result.states, 3).deny.size).toBe(0)
  })

  test('the inception seeds the agreement set', async () => {
    const { did, icp } = await build()
    const result = await foldLog({ did, input: { chain: [icp], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 0).agreement).toEqual(icp.event.ka)
  })

  test('a rotate replaces the agreement set', async () => {
    const { did, icp, rot } = await build()
    const result = await foldLog({ did, input: { chain: [icp, rot], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 1).agreement).toEqual(rot.event.ka)
    // Load-bearing: without it, a fold that ignored `ka` on rotate and carried the inception's
    // set forward would still pass every other assertion here.
    expect(at(result.states, 1).agreement).not.toEqual(icp.event.ka)
  })
})

describe('foldLog() and a revoke naming a key', () => {
  test('a key target lands in the deny set at that position and not before', async () => {
    const { did, icp, rot } = await build()
    // The key the inception established, which the rotate has since retired.
    const retired = keyTarget(at(icp.event.k, 0))
    const next = await settle(did, rot.event, [retired])
    const result = await foldLog({ did, input: { chain: [icp, rot, next], events: [] } })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 1).deny.has(retired)).toBe(false)
    expect(at(result.states, 2).deny.has(retired)).toBe(true)
    // It denies a key, not a holder: the key set the log publishes is the rotate's own.
    expect(at(result.states, 2).keys).toEqual(next.event.k)
  })

  test('a rotate cannot establish a key its own snapshot denies', async () => {
    // `d` is author-written wire data, so a rotate could otherwise publish a key set and deny it in
    // the same event — leaving a head whose `k` resolves to nothing.
    const { did, icp, rot } = await build()
    for (const key of [at(rot.event.k, 0), at(rot.event.ka, 0)]) {
      const selfDenying = await settle(did, icp.event, [keyTarget(key)])
      const result = await foldLog({ did, input: { chain: [icp, selfDenying], events: [] } })
      expect(result.ok).toBe(false)
      if (result.ok) return
      expect(result.reason).toMatch(/rotate establishes a denied key/)
    }

    // Control: the same rotate denying the keys it retires — the inception's — folds, so the
    // rejection is the collision and not the presence of `d`.
    const other = await settle(did, icp.event, [
      keyTarget(at(icp.event.k, 0)),
      keyTarget(at(icp.event.ka, 0)),
    ])
    expect((await foldLog({ did, input: { chain: [icp, other], events: [] } })).ok).toBe(true)
  })

  test('a denial of the committed next key leaves the generation no rotate that folds', async () => {
    // The route to the same collision that needs no hand-edited event: a snapshot may deny the key
    // its own `n` commits to — it is in no key set yet — and the rotate that later reveals it either
    // keeps the denial (and establishes a denied key) or drops it (and drops a retirement the chain
    // has now seen the key for). Pre-rotation leaves no other key to reveal, so only a reset goes on.
    const { did, icp, rot } = await build()
    const committedKey = encodeKey({
      publicKey: deriveKeyPair({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 3 }),
        alg: 'EdDSA',
      }).publicKey,
      alg: 'EdDSA',
    })
    const committed = keyTarget(committedKey)
    const denied = await settle(did, rot.event, [committed])
    expect((await foldLog({ did, input: { chain: [icp, rot, denied], events: [] } })).ok).toBe(true)

    const keeping = await settle(did, denied.event, [committed])
    expect(keeping.event.k).toEqual([committedKey])
    expect(
      await foldLog({ did, input: { chain: [icp, rot, denied, keeping], events: [] } }),
    ).toMatchObject({
      ok: false,
      index: 3,
    })
    expect(await foldReasonOf(did, [icp, rot, denied, keeping])).toMatch(
      /rotate establishes a denied key/,
    )
    const dropping = await settle(did, denied.event, [])
    expect(
      await foldLog({ did, input: { chain: [icp, rot, denied, dropping], events: [] } }),
    ).toEqual({
      ok: false,
      index: 3,
      reason: 'snapshot drops a retired key denial',
    })

    // Control: the identical rotate over a log whose snapshot denied a device DID instead. Same
    // signer, same commitment, same sequence — so the rejections above are the collision.
    const other = await settle(did, rot.event, [stolen])
    expect(
      (
        await foldLog({
          did,
          input: {
            chain: [icp, rot, other, await settle(did, other.event, [])],
            events: [],
          },
        })
      ).ok,
    ).toBe(true)
  })
})

async function foldReasonOf(did: string, log: Array<SignedEvent>): Promise<string | undefined> {
  const result = await foldLog({ did, input: { chain: log, events: [] } })
  return result.ok ? undefined : result.reason
}

describe('keyStateAt()', () => {
  test('returns the state after the event at that position', async () => {
    const { did, icp, rot, denying } = await build()
    const result = await foldLog({ did, input: { chain: [icp, rot, denying], events: [] } })
    expect(keyStateAt({ result, position: 1 })?.keys).toEqual(rot.event.k)
  })

  test('a device denied later is not denied at an earlier position', async () => {
    const { did, icp, rot, denying } = await build()
    const result = await foldLog({ did, input: { chain: [icp, rot, denying], events: [] } })
    expect(keyStateAt({ result, position: 1 })?.deny.has(stolen)).toBe(false)
    expect(keyStateAt({ result, position: 2 })?.deny.has(stolen)).toBe(true)
  })

  test('returns undefined past the end of the log', async () => {
    const { did, icp } = await build()
    expect(
      keyStateAt({
        result: await foldLog({ did, input: { chain: [icp], events: [] } }),
        position: 9,
      }),
    ).toBeUndefined()
  })
})
