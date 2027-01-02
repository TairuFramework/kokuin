import { encodePeer4 } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  type ControllerLog,
  createAdd,
  createInception,
  createRemove,
  createReset,
  createRevoke,
  createRotate,
  createSubjectRevoke,
  didFromInception,
  digestOf,
  epochHeads,
  foldLog,
  type MemberEntry,
  type SignedEvent,
  type StateSnapshot,
  subjectRevokeIndex,
  subjectRevokeIndices,
} from '../src/index.js'
import { chainHead } from './chain-head.js'
import { createMember, memberDID } from './member-fixture.js'

const seed = new Uint8Array(32).fill(1)
const profile = 0
const inception = await createInception({ seed, profile })
const did = didFromInception(inception.event)
const subject = 'did:key:zStolenPeer'
const empty: StateSnapshot = { members: [], deny: [] }
const peerKey = (await createMember(2)).key
const { longForm, shortForm } = encodePeer4({
  '@context': ['https://www.w3.org/ns/did/v1'],
  verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase: peerKey }],
  authentication: ['#key-0'],
})
const peerForms = [
  { denied: longForm, equivalent: shortForm },
  { denied: shortForm, equivalent: longForm },
]

async function skippedInception(prior: SignedEvent): Promise<SignedEvent> {
  const next = await rotate(prior)
  return {
    ...next,
    event: { ...inception.event, i: did, s: next.event.s, p: next.event.p, crit: false },
    sigs: [],
  } as unknown as SignedEvent
}

async function rotate(prior: SignedEvent, deny: Array<string> = []): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile,
    did,
    prior: prior.event,
    snapshot: { members: [], deny },
  })
}

async function assertFolds(chain: Array<SignedEvent>) {
  const folded = await foldLog({ did, input: { chain, events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  return folded.head
}

async function headOf(chain: Array<SignedEvent>, events: ControllerLog['events']) {
  const folded = await foldLog({ did, input: { chain, events } })
  if (!folded.ok) throw new Error(folded.reason)
  return folded.head
}

describe('subjectRevokeIndex()', () => {
  test('returns the chain index of a rotate newly denying the subject', async () => {
    const plain = await rotate(inception)
    const revoke = await rotate(plain, [subject])
    const chain = [inception, plain, revoke]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBe(2)
  })

  test('returns undefined for a plain rotate and for an inception alone', async () => {
    expect(await subjectRevokeIndex({ did, chain: [inception], subject })).toBeUndefined()
    expect(
      await subjectRevokeIndex({
        did,
        chain: [inception, await rotate(inception)],
        subject,
      }),
    ).toBeUndefined()
  })

  test('does not count a reset carrying the denial', async () => {
    const reset = await createReset({
      seed,
      profile,
      gen: 1,
      snapshot: { ...empty, deny: [subject] },
    })
    const chain = [inception, reset, await rotate(reset, [subject])]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBeUndefined()
  })

  test('attributes a carried denial to the first rotate that introduced it', async () => {
    const revoke = await rotate(inception, [subject])
    const chain = [inception, revoke, await rotate(revoke, [subject])]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBe(1)
  })

  test('finds re-denial after a reset denial is dropped', async () => {
    const reset = await createReset({
      seed,
      profile,
      gen: 1,
      snapshot: { ...empty, deny: [subject] },
    })
    const undeny = await rotate(reset)
    const chain = [inception, reset, undeny, await rotate(undeny, [subject])]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBe(3)
  })

  test('returns the first revoke even when a later rotate re-denies the subject', async () => {
    const revoke = await rotate(inception, [subject])
    const undeny = await rotate(revoke)
    const chain = [inception, revoke, undeny, await rotate(undeny, [subject])]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBe(1)
  })

  test('keeps did:key fragments distinct', async () => {
    const qualified = `${subject}#peer`
    const chain = [inception, await rotate(inception, [qualified])]
    expect((await assertFolds(chain)).deny.has(qualified)).toBe(true)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBeUndefined()
    expect(await subjectRevokeIndex({ did, chain, subject: qualified })).toBe(1)
  })

  test.each(peerForms)(
    'matches an equivalent peer DID ($denied)',
    async ({ denied, equivalent }) => {
      const chain = [inception, await rotate(inception, [denied])]
      await assertFolds(chain)
      expect(await subjectRevokeIndex({ did, chain, subject: equivalent })).toBe(1)
    },
  )

  test.each(peerForms)(
    'keeps the first revoke when a peer DID spelling changes ($denied)',
    async ({ denied, equivalent }) => {
      const revoke = await rotate(inception, [denied])
      const chain = [inception, revoke, await rotate(revoke, [equivalent])]
      await assertFolds(chain)
      expect(await subjectRevokeIndex({ did, chain, subject: equivalent })).toBe(1)
    },
  )

  test.each(peerForms)(
    'does not count a spelling change after a reset-carried denial ($denied)',
    async ({ denied, equivalent }) => {
      const reset = await createReset({
        seed,
        profile,
        gen: 1,
        snapshot: { ...empty, deny: [denied] },
      })
      const chain = [inception, reset, await rotate(reset, [equivalent])]
      await assertFolds(chain)
      expect(await subjectRevokeIndex({ did, chain, subject: equivalent })).toBeUndefined()
    },
  )

  test('refuses a non-critical inception skipped after the root inception', async () => {
    const skipped = await skippedInception(inception)
    const chain = [inception, skipped, await rotate(inception, [subject])]
    await assertFolds(chain)
    expect(await subjectRevokeIndex({ did, chain, subject })).toBeUndefined()
  })

  test('returns undefined if a later invalid event prevents the whole chain folding', async () => {
    const revoke = await rotate(inception, [subject])
    const invalid = { ...(await rotate(revoke, [subject])), sigs: [] }
    expect(
      await subjectRevokeIndex({ did, chain: [inception, revoke, invalid], subject }),
    ).toBeUndefined()
  })

  test('returns undefined for an empty chain or a different controller DID', async () => {
    expect(await subjectRevokeIndex({ did, chain: [], subject })).toBeUndefined()
    const otherDID = didFromInception(
      (await createInception({ seed: new Uint8Array(32).fill(2), profile })).event,
    )
    expect(
      await subjectRevokeIndex({
        did: otherDID,
        chain: [inception, await rotate(inception, [subject])],
        subject,
      }),
    ).toBeUndefined()
  })

  test('refuses chain revokes even when marked non-critical', async () => {
    const revoke = await rotate(inception, [subject])
    for (const crit of [true, false]) {
      const legacy = {
        ...revoke,
        event: { ...revoke.event, t: 'rev', crit },
      } as unknown as SignedEvent
      const chain = [inception, legacy, revoke]
      expect(await subjectRevokeIndex({ did, chain, subject })).toBeUndefined()
      await expect(
        async () => await createSubjectRevoke({ seed, profile, did, chain, events: [], subject }),
      ).rejects.toThrow()
    }
  })
})

describe('createSubjectRevoke()', () => {
  test('creates a valid revoke while preserving snapshot members and existing denials', async () => {
    const memberKey = (await createMember(2)).key
    if (memberKey == null) throw new Error('Missing member key')
    const member: MemberEntry = {
      did: memberDID(memberKey),
      key: memberKey,
      add: digestOf({ member: memberKey }),
      lease: 1_900_000_000,
    }
    const prior = await createRotate({
      seed,
      profile,
      did,
      prior: inception.event,
      state: await chainHead(did, [inception]),
      snapshot: { members: [member], deny: ['did:key:zOtherPeer'] },
    })
    const chain = [inception, prior]
    const before = structuredClone(chain)
    const revoke = await createSubjectRevoke({ seed, profile, did, chain, events: [], subject })
    const head = await assertFolds([...chain, revoke])
    expect(await subjectRevokeIndex({ did, chain: [...chain, revoke], subject })).toBe(2)
    expect([...head.deny]).toEqual(['did:key:zOtherPeer', subject])
    expect([...head.members.values()]).toEqual([{ ...member, removed: false, effective: true }])
    expect(chain).toEqual(before)
  })

  test('keeps members that were added, removed and denied by events', async () => {
    const [kept, dropped] = await Promise.all([createMember(3), createMember(4)])
    const add = async (member: { did: string; key: string }, events: ControllerLog['events']) =>
      await createAdd({
        seed,
        profile,
        did,
        head: await headOf([inception], events),
        parents: await epochHeads({ did, log: { chain: [inception], events } }),
        member: { ...member, lease: 1_900_000_000 },
      })
    const events: ControllerLog['events'] = []
    events.push(await add({ did: kept.did, key: kept.key }, events))
    events.push(await add({ did: dropped.did, key: dropped.key }, events))
    const next = async () => ({
      did,
      head: await headOf([inception], events),
      parents: await epochHeads({ did, log: { chain: [inception], events } }),
      signer: { root: { seed, profile } },
    })
    events.push(await createRemove({ ...(await next()), add: digestOf(events[1]?.event) }))
    events.push(await createRevoke({ ...(await next()), target: 'did:key:zOtherPeer' }))
    const before = await headOf([inception], events)
    expect([...before.members.values()].map(({ did, removed }) => ({ did, removed }))).toEqual(
      expect.arrayContaining([
        { did: kept.did, removed: false },
        { did: dropped.did, removed: true },
      ]),
    )
    const chain = [inception]
    const revoke = await createSubjectRevoke({ seed, profile, did, chain, events, subject })
    const after = await headOf([...chain, revoke], events)
    expect([...after.members.values()]).toEqual([before.members.get(digestOf(events[0]?.event))])
    expect([...(after.tombstones?.values() ?? [])].map(({ did }) => did)).toEqual([dropped.did])
    expect([...after.deny]).toEqual(['did:key:zOtherPeer', subject])
    expect(await subjectRevokeIndex({ did, chain: [...chain, revoke], subject })).toBe(1)
  })

  test('records a denial on the chain that only an event made so far', async () => {
    const chain = [inception]
    const head = await headOf(chain, [])
    const events = [
      await createRevoke({
        did,
        head,
        parents: [head.epoch],
        signer: { root: { seed, profile } },
        target: subject,
      }),
    ]
    const revoke = await createSubjectRevoke({ seed, profile, did, chain, events, subject })
    expect([...(await headOf([...chain, revoke], events)).deny]).toEqual([subject])
    expect(await subjectRevokeIndex({ did, chain: [...chain, revoke], subject })).toBe(1)
  })

  test('creates a same-generation revoke after a reset', async () => {
    const chain = [inception, await createReset({ seed, profile, gen: 2 })]
    const revoke = await createSubjectRevoke({ seed, profile, did, chain, events: [], subject })
    expect((await assertFolds([...chain, revoke])).gen).toBe(2)
    expect(await subjectRevokeIndex({ did, chain: [...chain, revoke], subject })).toBe(2)
  })

  test('throws if the subject is already denied', async () => {
    const chain = [inception, await rotate(inception, [subject])]
    await expect(
      async () => await createSubjectRevoke({ seed, profile, did, chain, events: [], subject }),
    ).rejects.toThrow(/already denied/)
  })

  test.each(peerForms)(
    'throws if an equivalent peer DID is already denied ($denied)',
    async ({ denied, equivalent }) => {
      const chain = [inception, await rotate(inception, [denied])]
      await assertFolds(chain)
      await expect(
        async () =>
          await createSubjectRevoke({ seed, profile, did, chain, events: [], subject: equivalent }),
      ).rejects.toThrow(/already denied/)
    },
  )

  test('refuses a skipped inception rather than building an invalid rotate', async () => {
    const chain = [inception, await skippedInception(inception)]
    await assertFolds(chain)
    await expect(
      async () => await createSubjectRevoke({ seed, profile, did, chain, events: [], subject }),
    ).rejects.toThrow(/root-only chain/)
  })

  test('throws if the chain does not fold', async () => {
    for (const chain of [[], [inception, { ...(await rotate(inception)), sigs: [] }]]) {
      await expect(
        async () => await createSubjectRevoke({ seed, profile, did, chain, events: [], subject }),
      ).rejects.toThrow(/empty log|invalid rotate/)
    }
  })
})

describe('subjectRevokeIndices()', () => {
  test('returns every revoke, including a re-revoke after a reset cleared the denial', async () => {
    const revoke = await rotate(inception, [subject])
    const reset = await createReset({ seed, profile, gen: 1 })
    const rerevoke = await rotate(reset, [subject])
    const chain = [inception, revoke, reset, rerevoke]
    await assertFolds(chain)
    expect(await subjectRevokeIndices({ did, chain, subject })).toEqual([1, 3])
    expect(await subjectRevokeIndex({ did, chain, subject })).toBe(1)
  })

  test('returns an empty array for a chain without a revoke and for an invalid chain', async () => {
    expect(
      await subjectRevokeIndices({
        did,
        chain: [inception, await rotate(inception)],
        subject,
      }),
    ).toEqual([])
    expect(
      await subjectRevokeIndices({
        did,
        chain: [inception, await skippedInception(inception)],
        subject,
      }),
    ).toEqual([])
  })
})
