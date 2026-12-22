import { normalizeDID } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type EventCommon,
  type SignedEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { resolveBranches } from '../src/supersede.js'
import { chainHead } from './chain-head.js'
import { createMember } from './member-fixture.js'

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(1)
const victim = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function build() {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  return { did, icp }
}

async function settle(did: string, prior: EventCommon, deny: Array<string>): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile: 0,
    did,
    prior,
    snapshot: { members: [], deny },
  })
}

describe('resolveBranches()', () => {
  test('a longer branch at the same generation wins on sequence', async () => {
    const { did, icp } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const result = await resolveBranches({ did, chains: [[icp], [icp, rot]] })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.winner).toHaveLength(2)
  })

  test('a higher generation wins outright over a longer lower generation', async () => {
    const { did, icp } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const denying = await settle(did, rot.event, [victim])
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const result = await resolveBranches({
      did,
      chains: [
        [icp, rot, denying],
        [icp, reset],
      ],
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.winner, 1).event.g).toBe(1)
  })

  test('two different rotates at the same position are duplicity, not a merge', async () => {
    const { did, icp } = await build()
    const rotateA = await settle(did, icp.event, [victim])
    const rotateB = await settle(did, icp.event, ['did:key:zOther'])
    const result = await resolveBranches({
      did,
      chains: [
        [icp, rotateA],
        [icp, rotateB],
      ],
    })
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.duplicity.gen).toBe(0)
    expect(result.duplicity.seq).toBe(1)
  })

  test('re-derivation is idempotent, so identical branches are not duplicity', async () => {
    const { did, icp } = await build()
    const a = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const b = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const result = await resolveBranches({
      did,
      chains: [
        [icp, a],
        [icp, b],
      ],
    })
    expect(result.ok).toBe(true)
  })

  test('a single branch resolves to itself', async () => {
    const { did, icp } = await build()
    const result = await resolveBranches({ did, chains: [[icp]] })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.superseded).toBe(0)
  })

  test('duplicity is reported at the divergence point, not at the heads', async () => {
    const { did, icp } = await build()
    const forkA = await settle(did, icp.event, [victim])
    const forkB = await settle(did, icp.event, ['did:key:zOther'])
    const forkBNext = await settle(did, forkB.event, ['did:key:zThird'])
    const result = await resolveBranches({
      did,
      chains: [
        [icp, forkA],
        [icp, forkB, forkBNext],
      ],
    })
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.duplicity.gen).toBe(0)
    expect(result.duplicity.seq).toBe(1)
    expect(result.duplicity.digests).toEqual([digestOf(forkA.event), digestOf(forkB.event)].sort())
  })

  test('a branch whose only extension is a skipped event cannot force duplicity', async () => {
    const { did, icp } = await build()
    const honest = [icp, await settle(did, icp.event, [victim])]
    const noise = [
      icp,
      {
        event: { v: 1, t: 'nop', i: did, g: 0, s: 1, p: digestOf(icp.event), crit: false },
        sigs: [],
      } as unknown as SignedEvent,
    ]
    expect((await foldLog({ did, input: { chain: noise, events: [] } })).ok).toBe(true)

    for (const order of [
      [honest, noise],
      [noise, honest],
    ]) {
      const result = await resolveBranches({ did, chains: order })
      expect(result.ok).toBe(true)
      if (!result.ok) continue
      expect(result.winner).toBe(honest)
      expect(result.superseded).toBe(0)
    }
  })

  test('the representative of a de-duplicated head does not depend on presentation order', async () => {
    const { did, icp } = await build()
    const noise = (tag: string) => {
      return [
        icp,
        {
          event: { v: 1, t: tag, i: did, g: 0, s: 1, p: digestOf(icp.event), crit: false },
          sigs: [],
        } as unknown as SignedEvent,
      ] as Array<SignedEvent>
    }
    const a = noise('nop')
    const b = noise('pon')

    const forward = await resolveBranches({ did, chains: [a, b] })
    const backward = await resolveBranches({ did, chains: [b, a] })
    expect(forward.ok && backward.ok).toBe(true)
    if (!forward.ok || !backward.ok) return
    expect(forward.winner).toBe(backward.winner)
    expect(forward.superseded).toBe(backward.superseded)
  })

  test('a branch padded with a skipped event does not outrank the branch it pads', async () => {
    const { did, icp } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const honest = [icp, rot]
    const padded = [
      ...honest,
      {
        event: { v: 1, t: 'nop', i: did, g: 0, s: 2, p: digestOf(rot.event), crit: false },
        sigs: [],
      } as unknown as SignedEvent,
    ]
    expect((await foldLog({ did, input: { chain: padded, events: [] } })).ok).toBe(true)

    for (const order of [
      [honest, padded],
      [padded, honest],
    ]) {
      const result = await resolveBranches({ did, chains: order })
      expect(result.ok).toBe(true)
      if (!result.ok) continue
      expect(result.winner).toBe(honest)
      expect(result.superseded).toBe(0)
    }
  })

  test('a three-way fork reports the same duplicity regardless of presentation order', async () => {
    const { did, icp } = await build()
    const branches = [
      [icp, await settle(did, icp.event, [victim])],
      [icp, await settle(did, icp.event, ['did:key:zOtherVictim'])],
      [icp, await settle(did, icp.event, [])],
    ]
    const orderings = [
      [at(branches, 0), at(branches, 1), at(branches, 2)],
      [at(branches, 0), at(branches, 2), at(branches, 1)],
      [at(branches, 2), at(branches, 0), at(branches, 1)],
    ]
    const first = await resolveBranches({ did, chains: at(orderings, 0) })
    expect(first.ok).toBe(false)
    for (const order of orderings) {
      expect(await resolveBranches({ did, chains: order })).toEqual(first)
    }
  })

  test('a snapshot reset and a blind one at one generation are duplicity until a higher reset', async () => {
    const { did, icp } = await build()
    const snapshot = [
      icp,
      await createReset({
        seed,
        profile: 0,
        gen: 1,
        snapshot: { members: [], deny: [victim] },
      }),
    ]
    const blind = [icp, await createReset({ seed, profile: 0, gen: 1 })]
    const higher = [icp, await createReset({ seed, profile: 0, gen: 2 })]
    const forked = await resolveBranches({ did, chains: [snapshot, blind] })
    expect(forked).toEqual(await resolveBranches({ did, chains: [blind, snapshot] }))
    expect(forked.ok).toBe(false)
    if (forked.ok) return
    expect(forked.failure).toBe('duplicity')
    expect([forked.duplicity.gen, forked.duplicity.seq]).toEqual([1, 0])
    expect(
      (
        await resolveBranches({
          did,
          chains: [blind, [icp, await createReset({ seed, profile: 0, gen: 1 })]],
        })
      ).ok,
    ).toBe(true)

    const settled = await resolveBranches({ did, chains: [snapshot, higher, blind] })
    expect(settled.ok && settled.winner).toEqual(higher)
  })
})

describe('a reset re-parented onto a different prefix', async () => {
  const { did, icp } = await build()
  const rot0 = await settle(did, icp.event, [])
  for (const [name, reset] of [
    ['blind', await createReset({ seed, profile: 0, gen: 1 })],
    [
      'with a snapshot',
      await createReset({
        seed,
        profile: 0,
        gen: 1,
        snapshot: { members: [], deny: [victim] },
      }),
    ],
  ] as const) {
    test(`${name}: the history carried further wins, in either order`, async () => {
      const appended = [icp, rot0, reset]
      const carried = [icp, reset, await settle(did, reset.event, [])]
      for (const order of [
        [appended, carried],
        [carried, appended],
      ]) {
        const result = await resolveBranches({ did, chains: order })
        expect(result.ok).toBe(true)
        if (!result.ok) return
        expect(result.winner).toEqual(carried)
        expect(result.superseded).toBe(1)
      }
    })

    test(`${name}: a rival rotate after the shared reset is still duplicity`, async () => {
      const one = [icp, rot0, reset, await settle(did, reset.event, ['did:key:zOne'])]
      const two = [icp, reset, await settle(did, reset.event, ['did:key:zTwo'])]
      for (const order of [
        [one, two],
        [two, one],
      ]) {
        const result = await resolveBranches({ did, chains: order })
        expect(result.ok).toBe(false)
        if (result.ok) return
        expect(result.failure).toBe('duplicity')
        expect([result.duplicity.gen, result.duplicity.seq]).toEqual([1, 1])
      }
    })
  }
})

test('each branch carries its own documents', async () => {
  const { did, icp } = await build()
  const { did: document, key } = await createMember(42)
  const member = { did: document, key, add: digestOf('admission'), lease: 1_900_000_000 }
  const writer = { seed, profile: 0, did, snapshot: { members: [member], deny: [] } }
  const scope = new ControllerFoldScope()
  const state = await chainHead(did, [icp])
  const added = await createRotate({ ...writer, prior: icp.event, state })
  const other = await settle(did, icp.event, [])
  const first = await scope.fold({ did, input: { chain: [icp, added], events: [] } })
  if (!first.ok) throw new Error(first.reason)
  expect(first.head.members.get(member.add)?.did).toBe(document)

  const chain = [icp, other]
  const input = { chain, events: [] }
  const fork = await scope.fold({ did, input })
  if (!fork.ok) throw new Error(fork.reason)
  const cached = await scope.fold({ did, input })
  if (!cached.ok) throw new Error(cached.reason)
  const fresh = await chainHead(did, chain)
  expect(cached.head).toEqual(fresh)
  const params = { ...writer, prior: other.event }
  const next = await createRotate({ ...params, state: cached.head })
  expect(next.event).toEqual((await createRotate({ ...params, state: fresh })).event)
  expect(next.event.m?.[0]?.did).toBe(document)
  const extended = await scope.fold({ did, input: { chain: [...chain, next], events: [] } })
  if (!extended.ok) throw new Error(extended.reason)
  expect(extended.head.members.get(member.add)?.did).toBe(document)
})

test('siblings carry a common document independently through their next rotations', async () => {
  const { did, icp } = await build()
  const member = async (index: number) => {
    const { did, key } = await createMember(index)
    return { did, key, add: digestOf(index), lease: 1_900_000_000 }
  }
  const common = await member(43)
  const extra = await member(44)
  const state = await chainHead(did, [icp])
  const scope = new ControllerFoldScope()
  const check = async (chain: Array<SignedEvent>) => {
    const params = { did, input: { chain, events: [] } }
    const cached = await scope.fold(params)
    expect(cached).toEqual(await foldLog(params))
    if (!cached.ok) throw new Error(cached.reason)
    return cached.head
  }
  const siblings = await Promise.all(
    [[extra, common], [common]].map(async (members) => {
      const writer = { seed, profile: 0, did, snapshot: { members, deny: [] } }
      const rotation = await createRotate({ ...writer, prior: icp.event, state })
      expect(rotation.event.m).toEqual(members)
      return { writer, rotation }
    }),
  )
  for (const { rotation } of siblings) await check([icp, rotation])
  for (const { writer, rotation } of siblings) {
    const chain = [icp, rotation]
    const head = await check(chain)
    const next = await createRotate({ ...writer, prior: rotation.event, state: head })
    const { members } = writer.snapshot
    expect(next.event.m?.map(({ did }) => did)).toEqual(members.map(({ did }) => normalizeDID(did)))
    const extended = await check([...chain, next])
    expect(extended.documents.has(normalizeDID(extra.did))).toBe(members.includes(extra))
    for (const entry of members) expect(extended.members.get(entry.add)?.did).toBe(entry.did)
  }
})
