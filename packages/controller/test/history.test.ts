import { ed25519 } from '@noble/curves/ed25519.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import {
  type EpochLimits,
  type FoldEpochDetail,
  type FoldEpochParams,
  foldEpochDetailed,
  TOO_MANY_FAILED_SIGNATURES,
} from '../src/epoch.js'
import {
  createRemove,
  createRevoke,
  type EpochEvent,
  type EpochSigner,
  type RevokeEvent,
} from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type EventCommon,
  type MemberEntry,
  type RotateEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { type FoldResult, foldLog, type KeyState } from '../src/fold.js'
import {
  type AuthoritativeLogParams,
  authoritativeLog,
  authoritativeLogWithin,
  createMemoryLogStore,
  LOG_FORKED,
  LOG_NOT_AUTHORITATIVE,
} from '../src/history.js'
import { createControllerIdentity } from '../src/identity.js'
import { decodeKey, encodeKey } from '../src/keys.js'
import { MAX_FAILED_SIGNATURES } from '../src/limits.js'
import { type ControllerLog, mergeLogs, pruneLog } from '../src/log.js'
import { memberDID } from './member-fixture.js'

type RevokeParams = { target: string; parents?: Array<string>; signer?: EpochSigner; on?: KeyState }

async function detailOf(params: FoldEpochParams): Promise<FoldEpochDetail> {
  const detail = await foldEpochDetailed(params)
  if (!detail.ok) throw new Error(`epoch fold refused: ${detail.reason}`)
  return detail
}

const seed = new Uint8Array(32).fill(3)
const profile = 0
const context = 'history test'
const icp = await createInception({ seed, profile })
const did = didFromInception(icp.event)

const memberPrivateKey = new Uint8Array(32).fill(21)
const memberKey = encodeKey({ publicKey: ed25519.getPublicKey(memberPrivateKey), alg: 'EdDSA' })
const member: MemberEntry = {
  did: memberDID(memberKey),
  key: memberKey,
  add: digestOf('the add that admitted the member'),
  lease: 1_900_000_000,
}

async function settle(
  prior: EventCommon,
  deny: Array<string> = [],
): Promise<SignedEvent<RotateEvent>> {
  return await createRotate({
    seed,
    profile,
    did,
    prior,
    snapshot: { members: [member], deny },
  })
}

async function folded(log: ControllerLog): Promise<Extract<FoldResult, { ok: true }>> {
  const result = await foldLog({ did, input: log })
  if (!result.ok) {
    throw new Error(`fixture does not fold: ${result.reason}`)
  }
  return result
}

const rot = await settle(icp.event)
const chain = [icp, rot]
const head = (await folded({ chain, events: [] })).head

const root: EpochSigner = { root: { seed, profile } }
const asMember: EpochSigner = { member: { privateKey: memberPrivateKey, add: member.add } }

async function revoke({
  target,
  parents = [head.epoch],
  signer = root,
  on = head,
}: RevokeParams): Promise<SignedEvent<EpochEvent>> {
  return await createRevoke({ signer, did, head: on, parents, target })
}

async function underLimit({
  limits,
  ...params
}: AuthoritativeLogParams & { limits: Partial<EpochLimits> }) {
  return await authoritativeLogWithin(params, limits)
}

const digest = (signed: SignedEvent<EpochEvent>): string => digestOf(signed.event)

const revA = await revoke({ target: 'did:key:zA', parents: [head.epoch], signer: asMember })
const revB = await revoke({ target: 'did:key:zB' })
const child = await revoke({ target: 'did:key:zC', parents: [digest(revA), digest(revB)] })
const withRevA: ControllerLog = { chain, events: [revA] }
const withRevB: ControllerLog = { chain, events: [revB] }

function unsignedRevoke(n: number): SignedEvent<EpochEvent> {
  const event: RevokeEvent = { ...(revB.event as RevokeEvent), x: `did:key:zFlood${n}` }
  return { event, sigs: ['AA'] }
}

async function deny(log: ControllerLog): Promise<Array<string>> {
  return [...(await folded(log)).head.deny].sort()
}

function stored(log: ControllerLog): Array<string> {
  return log.events.map(digest).sort()
}

describe('authoritativeLog()', () => {
  test('a verifier never forgets an event it has seen', async () => {
    const store = createMemoryLogStore()
    await store.merge({
      did,
      update: async (current) => {
        return (await authoritativeLog({ did, loaded: withRevA, seen: current, context })).log
      },
    })
    await store.merge({
      did,
      update: async (current) => {
        return (await authoritativeLog({ did, loaded: withRevB, seen: current, context })).log
      },
    })
    const log = await store.get(did)
    if (log === undefined) {
      throw new Error('nothing stored')
    }
    expect(await deny(log)).toEqual(['did:key:zA', 'did:key:zB'])
  })

  test('the result answers for the union, not for the presentation alone', async () => {
    const first = await authoritativeLog({ did, loaded: withRevA, seen: undefined, context })
    const { result } = await authoritativeLog({ did, loaded: withRevB, seen: first.log, context })
    expect([...result.head.deny].sort()).toEqual(['did:key:zA', 'did:key:zB'])
  })

  test('a pending event is not stored, and applies once presented beside its parents', async () => {
    const early = await authoritativeLog({
      did,
      loaded: { chain, events: [child] },
      seen: undefined,
      context,
    })
    expect(early.result.pending).toBe(1)
    expect(early.log.events).toHaveLength(0)

    const parents = await authoritativeLog({
      did,
      loaded: { chain, events: [revA, revB] },
      seen: early.log,
      context,
    })
    const late = await authoritativeLog({
      did,
      loaded: { chain, events: [child] },
      seen: parents.log,
      context,
    })
    expect(late.result.pending).toBe(0)
    expect(late.result.head.deny.has('did:key:zC')).toBe(true)
    expect(stored(late.log)).toEqual([revA, revB, child].map(digest).sort())
  })

  test('unsigned epoch events up to the failed-signature limit are neither stored nor saturating', async () => {
    const flood = {
      chain,
      events: Array.from({ length: MAX_FAILED_SIGNATURES }, (_, n) => unsignedRevoke(n)),
    }
    const { log, result } = await underLimit({
      did,
      loaded: flood,
      seen: undefined,
      context,
      limits: { MAX_EPOCH_EVENTS: 2 },
    })
    expect(log.events).toHaveLength(0)
    expect(result.head.saturated).toBe(false)
    expect(result.rejected).toBe(MAX_FAILED_SIGNATURES)
  })

  test('thousands of unsigned epoch events are refused as a whole', async () => {
    const flood = { chain, events: Array.from({ length: 5000 }, (_, n) => unsignedRevoke(n)) }
    await expect(async () => {
      return await underLimit({
        did,
        loaded: flood,
        seen: undefined,
        context,
        limits: { MAX_EPOCH_EVENTS: 2 },
      })
    }).rejects.toThrow(TOO_MANY_FAILED_SIGNATURES)
  })

  test('a forged event riding along with a valid one is dropped, the valid one kept', async () => {
    const loaded = { chain, events: [unsignedRevoke(0), revA, { junk: true }] as Array<never> }
    const { log } = await authoritativeLog({ did, loaded, seen: undefined, context })
    expect(log.events).toEqual([revA])
  })

  test('a forged copy of a genuine event never displaces the genuine signature', async () => {
    const forged = { event: revA.event, sigs: [revB.sigs[0] as string] }
    for (const events of [
      [forged, revA],
      [revA, forged],
    ]) {
      const { log } = await authoritativeLog({
        did,
        loaded: { chain, events },
        seen: undefined,
        context,
      })
      expect(log.events).toEqual([revA])
    }
    const alone = await authoritativeLog({
      did,
      loaded: { chain, events: [forged] },
      seen: undefined,
      context,
    })
    expect(alone.log.events).toHaveLength(0)
  })

  test('the copy remembered is the one the fold verified, even once its signer is removed', async () => {
    const removal = await createRemove({
      signer: root,
      did,
      head,
      parents: [head.epoch],
      add: member.add,
    })
    const forged = { event: revA.event, sigs: [revB.sigs[0] as string] }
    for (const events of [
      [forged, revA, removal],
      [removal, revA, forged],
    ]) {
      const { log, result } = await authoritativeLog({
        did,
        loaded: { chain, events },
        seen: undefined,
        context,
      })
      expect(result.head.members.get(member.add)?.effective).toBe(false)
      expect(result.head.deny.has('did:key:zA')).toBe(true)
      expect(stored(log)).toEqual([revA, removal].map(digest).sort())
      expect(log.events.find((entry) => digest(entry) === digest(revA))?.sigs).toEqual(revA.sigs)
    }
  })

  test('saturation persists when a later presentation carries only a subset', async () => {
    const limits = { MAX_EPOCH_EVENTS: 2 }
    const all = [revA, revB, child, await revoke({ target: 'did:key:zD' })]
    const first = await underLimit({
      did,
      loaded: { chain, events: all },
      seen: undefined,
      context,
      limits,
    })
    expect(first.result.head.saturated).toBe(true)
    expect(first.log.events).toHaveLength(3)
    expect(stored(first.log)).toEqual(first.result.applied.slice(0, 3).sort())
    const kept = new Set(first.log.events.map(digest))
    for (const { event } of first.log.events) {
      expect(event.p.every((parent) => parent === head.epoch || kept.has(parent))).toBe(true)
    }

    const later = await underLimit({ did, loaded: withRevA, seen: first.log, context, limits })
    expect(later.result.head.saturated).toBe(true)
    expect(
      (await underLimit({ did, loaded: withRevA, seen: undefined, context, limits })).result.head
        .saturated,
    ).toBe(false)
  })

  test('concurrent merges for one DID never lose an event', async () => {
    const store = createMemoryLogStore()
    const merge = (loaded: ControllerLog) => {
      return store.merge({
        did,
        update: async (current) => {
          await Promise.resolve()
          return (await authoritativeLog({ did, loaded, seen: current, context })).log
        },
      })
    }
    await Promise.all([merge(withRevA), merge(withRevB)])
    const log = await store.get(did)
    if (log === undefined) {
      throw new Error('nothing stored')
    }
    expect(await deny(log)).toEqual(['did:key:zA', 'did:key:zB'])
  })

  test('a failed update leaves the stored log alone and does not wedge the next merge', async () => {
    const store = createMemoryLogStore()
    await store.merge({ did, update: async () => withRevA })
    await expect(
      store.merge({
        did,
        update: async () => {
          throw new Error('refused')
        },
      }),
    ).rejects.toThrow('refused')
    expect(await store.get(did)).toEqual(withRevA)
    await store.merge({ did, update: async () => withRevB })
    expect(await store.get(did)).toEqual(withRevB)
  })

  test('a truncated chain is refused once the longer one has been seen', async () => {
    const later = await settle(rot.event, ['did:key:zLater'])
    const seen = (
      await authoritativeLog({
        did,
        loaded: { chain: [icp, rot, later], events: [] },
        seen: undefined,
        context,
      })
    ).log
    await expect(
      async () => await authoritativeLog({ did, loaded: withRevA, seen, context }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
  })

  test('a forked chain is refused', async () => {
    const seen = { chain: [icp, rot, await settle(rot.event, ['did:key:zOne'])], events: [] }
    const loaded = { chain: [icp, rot, await settle(rot.event, ['did:key:zTwo'])], events: [] }
    await expect(
      async () => await authoritativeLog({ did, loaded, seen, context }),
    ).rejects.toThrow(LOG_FORKED)
  })

  test('a stored log that no longer folds is no memory', async () => {
    const corrupt = { chain: [icp, { ...rot, sigs: ['AA'] }], events: [revA] }
    const { log } = await authoritativeLog({ did, loaded: withRevB, seen: corrupt, context })
    expect(log).toEqual(withRevB)
  })

  test('a settlement drops a flood: the next epoch folds without ingesting the old one', async () => {
    const limits = { MAX_EPOCH_EVENTS: 2 }
    const flooded = await underLimit({
      did,
      loaded: { chain, events: [revA, revB, child] },
      seen: undefined,
      context,
      limits,
    })
    expect(flooded.result.head.saturated).toBe(true)

    const settled = await settle(rot.event, ['did:key:zA'])
    const nextHead = (await folded({ chain: [icp, rot, settled], events: [] })).head
    const next = await revoke({
      target: 'did:key:zNext',
      parents: [nextHead.epoch],
      signer: root,
      on: nextHead,
    })
    const loaded = { chain: [icp, rot, settled], events: [next] }
    const { log, result } = await underLimit({ did, loaded, seen: flooded.log, context, limits })
    expect(result.head.saturated).toBe(false)
    expect([...result.head.deny].sort()).toEqual(['did:key:zA', 'did:key:zNext'])
    expect(flooded.log.events).toHaveLength(limits.MAX_EPOCH_EVENTS + 1)
    expect(log.events).toEqual([next])
    expect(await pruneLog({ did, input: log })).toEqual(log)
    expect(await deny(loaded)).toEqual(await deny(log))

    const withheld = await underLimit({
      did,
      loaded: { chain: loaded.chain, events: [] },
      seen: log,
      context,
      limits,
    })
    expect(withheld.result.head.deny.has('did:key:zNext')).toBe(true)
    expect(withheld.log.events).toEqual([next])
  })

  test('memory holds one epoch: saturating epoch after epoch never grows it', async () => {
    const limits = { MAX_EPOCH_EVENTS: 2 }
    let seen: ControllerLog | undefined
    let prior = rot
    let presented = chain
    for (let round = 0; round < 3; round++) {
      const on = (await folded({ chain: presented, events: [] })).head
      const events = await Promise.all(
        ['zW', 'zX', 'zY', 'zZ'].map(async (name) => {
          return await revoke({
            target: `did:key:${name}${round}`,
            parents: [on.epoch],
            signer: root,
            on,
          })
        }),
      )
      const { log, result } = await underLimit({
        did,
        loaded: { chain: presented, events },
        seen,
        context,
        limits,
      })
      expect(result.head.saturated).toBe(true)
      expect(log.events).toHaveLength(limits.MAX_EPOCH_EVENTS + 1)
      expect(log.events.every(({ event }) => event.e === on.epoch)).toBe(true)
      seen = log
      const next = await settle(prior.event)
      presented = [...presented, next]
      prior = next
    }
  })
})

describe('mergeLogs()', () => {
  test.each(['mergeLogs', 'LogStore.merge'] as const)(
    '%s: merge keeps rotations superseded by a reset so their ka still decapsulates',
    { timeout: 30_000 },
    async (path) => {
      const r2 = await settle(rot.event)
      const reset = await createReset({ seed, profile, gen: 1 })
      const next = await settle(reset.event)
      const key = rot.event.ka?.[0]
      if (key === undefined) throw new Error('Missing rotation ka')
      const sealed = xwing.encapsulate(decodeKey(key).publicKey)

      for (const fullChain of [
        [icp, rot, r2],
        [icp, rot, r2, reset],
      ]) {
        const full: ControllerLog = { chain: fullChain, events: [] }
        for (const recoveryChain of [
          [icp, reset],
          [icp, reset, next],
        ]) {
          const recovery: ControllerLog = { chain: recoveryChain, events: [] }
          const expected = [icp, rot, r2, ...recoveryChain.slice(1)]
          const current = (await folded(recovery)).head
          for (const [left, right] of [
            [full, recovery],
            [recovery, full],
          ] as const) {
            if (path === 'LogStore.merge' && right !== recovery) continue
            let merged: ControllerLog
            if (path === 'mergeLogs') {
              merged = await mergeLogs({ did, left, right })
            } else {
              const store = createMemoryLogStore()
              await store.merge({ did, update: async () => left })
              merged = await store.merge({
                did,
                update: async (seen) => {
                  return (await authoritativeLog({ did, loaded: right, seen, context })).log
                },
              })
              expect(await store.get(did)).toEqual(merged)
            }
            const result = await folded(merged)
            expect(result.head.digest).toBe(current.digest)
            expect(result.head.agreement).toEqual(current.agreement)
            const identity = await createControllerIdentity({ seed, profile, log: merged })
            expect(await identity.decapsulate({ enc: sealed.cipherText, key })).toEqual(
              sealed.sharedSecret,
            )
            expect(result.head.agreementHistory.map(({ key }) => key)).toEqual(
              expected.flatMap(({ event }) => event.ka ?? []),
            )
          }
        }
      }
    },
  )

  test('a chain that extends the other wins, whichever side it is on', async () => {
    const longer = { chain: [icp, rot, await settle(rot.event)], events: [] }
    const shorter = { chain: [icp, rot], events: [] }
    expect((await mergeLogs({ did, left: shorter, right: longer })).chain).toEqual(longer.chain)
    expect((await mergeLogs({ did, left: longer, right: shorter })).chain).toEqual(longer.chain)
  })

  test('events are a union, deduplicated by digest', async () => {
    const merged = await mergeLogs({
      did,
      left: { chain, events: [revA, revB] },
      right: { chain, events: [revB, child] },
    })
    expect(stored(merged)).toEqual([revA, revB, child].map(digest).sort())
  })

  test('a pending event applies once merged with the log carrying its parent', async () => {
    const early = { chain, events: [child] }
    expect((await folded(early)).pending).toBe(1)
    const merged = await mergeLogs({
      did,
      left: early,
      right: { chain, events: [revA, revB] },
    })
    expect((await folded(merged)).pending).toBe(0)
    expect((await folded(merged)).head.deny.has('did:key:zC')).toBe(true)
  })

  test('a forged copy merged first does not shadow the genuine one', async () => {
    const forged = { event: revA.event, sigs: [revB.sigs[0] as string] }
    const merged = await mergeLogs({ did, left: { chain, events: [forged] }, right: withRevA })
    expect((await folded(merged)).head.deny.has('did:key:zA')).toBe(true)
  })

  test('a fork does not merge', async () => {
    const one = { chain: [icp, rot, await settle(rot.event, ['did:key:zOne'])], events: [] }
    const two = { chain: [icp, rot, await settle(rot.event, ['did:key:zTwo'])], events: [] }
    await expect(async () => await mergeLogs({ did, left: one, right: two })).rejects.toThrow(
      LOG_FORKED,
    )
  })

  test('a higher-generation reset wins over a longer lower generation', async () => {
    const reset = await createReset({ seed, profile, gen: 1 })
    const lower = { chain: [icp, rot, await settle(rot.event)], events: [revA] }
    const higher = { chain: [icp, reset], events: [] }
    const expected = [...lower.chain, reset]
    expect((await mergeLogs({ did, left: lower, right: higher })).chain).toEqual(expected)
    expect((await mergeLogs({ did, left: higher, right: lower })).chain).toEqual(expected)
  })
})

describe('the copy the fold verifies', async () => {
  const secondKey = new Uint8Array(32).fill(31)
  const anchor = {
    ...head,
    keys: [...head.keys, encodeKey({ publicKey: ed25519.getPublicKey(secondKey), alg: 'EdDSA' })],
  }
  const once = await revoke({ target: 'did:key:zTwoKeys' })
  const genuine = {
    event: once.event,
    sigs: [
      ...once.sigs,
      ...(await signEvent(once.event, [{ alg: 'EdDSA', privateKey: secondKey }])),
    ],
  }
  const joined = { event: once.event, sigs: [genuine.sigs.join(',')] }

  test('a forgery spelling the genuine signatures as one string never shadows them', async () => {
    for (const events of [
      [joined, genuine],
      [genuine, joined],
    ]) {
      const folded = await detailOf({ did, chainStates: [anchor], events })
      expect(folded.applied).toEqual([digest(once)])
      expect(folded.rejected).toBe(0)
      expect(folded.authentic.get(digest(once))?.sigs).toEqual(genuine.sigs)
    }
  })

  test('CONTROL — the joined forgery alone is refused', async () => {
    const folded = await detailOf({ did, chainStates: [anchor], events: [joined] })
    expect(folded.applied).toEqual([])
    expect(folded.rejected).toBe(1)
  })
})

describe('a reset re-parented onto a different prefix', async () => {
  const reset = await createReset({ seed, profile, gen: 1 })
  const appended = { chain: [icp, rot, reset], events: [] }
  const carried = {
    chain: [
      icp,
      reset,
      await createRotate({
        seed,
        profile,
        did,
        prior: reset.event,
        snapshot: { members: [], deny: [] },
      }),
    ],
    events: [],
  }

  const retained = [icp, rot, ...carried.chain.slice(1)]

  test('mergeLogs keeps the history carried further, in either order', async () => {
    expect((await mergeLogs({ did, left: appended, right: carried })).chain).toEqual(retained)
    expect((await mergeLogs({ did, left: carried, right: appended })).chain).toEqual(retained)
  })

  test('authoritativeLog accepts it carried further and refuses it served behind', async () => {
    expect(
      (await authoritativeLog({ did, loaded: carried, seen: appended, context })).log.chain,
    ).toEqual(retained)
    await expect(
      async () => await authoritativeLog({ did, loaded: appended, seen: carried, context }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
  })
})

describe('pruneLog()', () => {
  test('a pruned and a full store fold to the same head', async () => {
    const oldEvent = revA
    const reset = await createReset({
      seed,
      profile,
      gen: 1,
      snapshot: {
        members: [member],
        deny: ['did:key:zCarried'],
      },
    })
    const resetHead = (
      await folded({ chain: [icp, rot, await settle(rot.event), reset], events: [] })
    ).head
    const genOneRot = await createRotate({
      seed,
      profile,
      did,
      prior: reset.event,
      snapshot: { members: [member], deny: ['did:key:zCarried'] },
    })
    const fullChain = [icp, rot, await settle(rot.event), reset, genOneRot]
    const liveHead = (await folded({ chain: fullChain, events: [] })).head
    expect(liveHead.gen).toBe(1)
    const live = await revoke({
      target: 'did:key:zLive',
      parents: [liveHead.epoch],
      signer: root,
      on: liveHead,
    })
    const liveMember = await revoke({
      target: 'did:key:zLiveMember',
      parents: [liveHead.epoch],
      signer: asMember,
      on: liveHead,
    })
    const stale = await revoke({
      target: 'did:key:zStale',
      parents: [resetHead.epoch],
      signer: root,
      on: resetHead,
    })
    const full = {
      chain: fullChain,
      events: [oldEvent, stale, live, liveMember, unsignedRevoke(1)],
    }

    const pruned = await pruneLog({ did, input: full })
    expect(pruned.chain).toEqual(fullChain)
    expect(stored(pruned)).toEqual([live, liveMember].map(digest).sort())

    const a = await folded(full)
    const b = await folded(pruned)
    expect(b.head).toEqual(a.head)
    expect(b.applied).toEqual(a.applied)
  })

  test('generation 0 keeps its whole chain', async () => {
    const longer = [icp, rot, await settle(rot.event)]
    expect((await pruneLog({ did, input: { chain: longer, events: [] } })).chain).toEqual(longer)
  })
})
