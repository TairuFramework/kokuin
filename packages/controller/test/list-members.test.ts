import { normalizeDID } from '@kokuin/token'
import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import type { EpochEvent } from '../src/epoch-events.js'
import { createAdd, createRemove, createRenew, createRevoke } from '../src/epoch-events.js'
import type { SignedEvent } from '../src/events.js'
import { createInception, createReset, didFromInception } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { createControllerResolver } from '../src/resolver.js'
import { createMember } from './member-fixture.js'

const seed = new Uint8Array(32).fill(1)
const profile = 0
const inception = await createInception({ seed, profile })
const did = didFromInception(inception.event)
const folded = await foldLog({ did, input: { chain: [inception], events: [] } })
if (!folded.ok) throw new Error(folded.reason)
const head = folded.head
const base = { did, head, parents: [head.epoch], seed, profile }
const members = await Promise.all([11, 12, 13, 14].map(createMember))
const adds = await Promise.all(
  members.map((member) => createAdd({ ...base, member: { ...member, lease: 100 } })),
)

function resolver(
  events: Array<SignedEvent<EpochEvent>> = adds,
  chain: Array<SignedEvent> = [inception],
) {
  return createControllerResolver({ loadLog: async () => ({ chain, events }) })
}

test('lists effective members sorted by did', async () => {
  const expected = adds
    .map(({ event }) => ({
      did: normalizeDID(event.did),
      longForm: event.did,
      key: event.key,
      add: digestOf(event),
      lease: 100,
    }))
    .sort((a, b) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0))
  const live = resolver()
  expect(await live.listMembers({ did, at: 99 })).toEqual(expected)
  expect(await live.frozen().listMembers({ did, at: 99 })).toEqual(expected)
  expect(await live.listMembers({ did, at: 100 })).toEqual([])
})

test('omits removed, denied and lease-expired members', async () => {
  const [first, second, third] = adds
  if (first == null || second == null || third == null) throw new Error('expected three adds')
  const parents = adds.map(({ event }) => digestOf(event))
  const signer = { root: { seed, profile } }
  const removed = await createRemove({ ...base, parents, signer, add: digestOf(first.event) })
  const denied = await createRevoke({
    ...base,
    parents,
    signer,
    target: normalizeDID(second.event.did),
  })
  const renewed = await createRenew({
    ...base,
    parents,
    signer,
    add: digestOf(third.event),
    lease: 200,
  })
  expect(await resolver([...adds, removed, denied, renewed]).listMembers({ did, at: 100 })).toEqual(
    [
      {
        did: normalizeDID(third.event.did),
        longForm: third.event.did,
        key: third.event.key,
        add: digestOf(third.event),
        lease: 200,
      },
    ],
  )
})

test('omits members of an earlier generation', async () => {
  const reset = await createReset({ seed, profile, gen: 1, snapshot: { members: [], deny: [] } })
  expect(await resolver(adds, [inception, reset]).listMembers({ did, at: 0 })).toEqual([])
})
