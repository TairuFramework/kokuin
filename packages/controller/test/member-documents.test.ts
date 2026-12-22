import { normalizeDID } from '@kokuin/token'
import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import { createAdd, createRevoke } from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type MemberEntry,
  type SignedEvent,
  type StateSnapshot,
  signEvent,
} from '../src/events.js'
import {
  foldLog,
  SNAPSHOT_MEMBER_DID_MISMATCH,
  SNAPSHOT_MEMBER_DOCUMENT_MISSING,
  SNAPSHOT_MEMBER_DOCUMENT_REPEATED,
  snapshotOf,
} from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { createMember, memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const root = { seed: new Uint8Array(32).fill(7), profile: 0 }
const icp = await createInception(root)
const did = didFromInception(icp.event)
const writer = { ...root, did }
const entries = await Promise.all(
  Array.from({ length: 10 }, async (_, i) => {
    const { key } = await createMember(i + 10)
    return { key, did: memberDID(key), lease: 1_900_000_000, add: digestOf(i) }
  }),
)
const [a, b] = entries
if (!a || !b) throw new Error('missing members')
const short = normalizeDID(a.did)
const snapshot = { members: [a], deny: [] }
const foldScope = new ControllerFoldScope()

async function headOf(chain: Array<SignedEvent>) {
  const result = await foldLog({ did, input: { chain, events: [] }, foldScope })
  if (!result.ok) throw new Error(result.reason)
  return result.head
}
const initial = await headOf([icp])

async function append(chain: Array<SignedEvent>, snapshot: StateSnapshot) {
  const prior = chain.at(-1)
  if (!prior) throw new Error('missing prior')
  const rot = await createRotate({
    ...writer,
    prior: prior.event,
    state: await headOf(chain),
    snapshot,
  })
  chain.push(rot)
  return rot.event
}

test('first appearance, reuse, reordering and return after omission', async () => {
  const chain: Array<SignedEvent> = [icp]
  const both = { members: [a, b], deny: [] }
  for (let i = 0; i < 5; i++) {
    const event = await append(chain, both)
    expect(event.m?.[0]?.did).toBe(i === 0 ? a.did : short)
    expect((await headOf(chain)).members.get(a.add)?.did).toBe(a.did)
  }
  await append(chain, { members: [b], deny: [] })
  expect((await append(chain, { members: [b, a], deny: [] })).m?.[1]?.did).toBe(short)
  await headOf(chain)
})

test('a dropped member returns by short DID on the third rotation', async () => {
  const chain: Array<SignedEvent> = [icp]
  await append(chain, snapshot)
  const first = await headOf(chain)
  await append(chain, { members: [], deny: [] })
  const dropped = await headOf(chain)
  expect(dropped.members.size).toBe(0)
  expect(dropped.documents.get(short)?.did).toBe(a.did)
  expect((await append(chain, snapshot)).m?.[0]?.did).toBe(short)
  expect((await headOf(chain)).members.get(a.add)?.did).toBe(a.did)
  expect(initial.documents.size).toBe(0)
  expect(first.documents.get(short)?.did).toBe(a.did)
})

test('removed entries carry documents and resolve to long forms', async () => {
  const chain: Array<SignedEvent> = [icp]
  for (const expected of [a.did, short]) {
    expect((await append(chain, { members: [], removed: [a], deny: [] })).u?.[0]?.did).toBe(
      expected,
    )
    expect((await headOf(chain)).tombstones?.get(a.add)?.did).toBe(a.did)
  }
})

test('members precede removed entries and reset starts fresh', async () => {
  const chain: Array<SignedEvent> = [icp]
  const both = { ...snapshot, removed: [{ ...a, add: 'old' }] }
  expect((await append(chain, both)).u?.[0]?.did).toBe(short)
  expect((await append(chain, both)).m?.[0]?.did).toBe(short)
  const reset = await createReset({
    ...root,
    gen: 1,
    snapshot: snapshotOf({ state: await headOf(chain) }),
  })
  expect(reset.event.m?.[0]?.did).toBe(a.did)
  expect(reset.event.u).toBeUndefined()
  const fresh = await headOf([icp, reset])
  expect(fresh.documents.get(short)?.did).toBe(a.did)
  expect(fresh.members.get(a.add)?.did).toBe(a.did)
})

test('epoch add does not carry a document', async () => {
  const add = await createAdd({
    ...writer,
    head: initial,
    parents: [initial.epoch],
    member: { did: a.did, key: a.key, lease: a.lease },
  })
  const result = await foldLog({ did, input: { chain: [icp], events: [add] } })
  if (!result.ok) throw new Error(result.reason)
  const state = result.head
  expect(state.documents.size).toBe(0)
  const rot = await createRotate({
    ...writer,
    state,
    prior: icp.event,
    snapshot: snapshotOf({ state }),
  })
  expect(rot.event.m?.[0]?.did).toBe(a.did)
  await headOf([icp, rot])
})

test('writers require matching state for members and logical long forms', async () => {
  const params = { ...writer, prior: icp.event, snapshot }
  await expect(createRotate(params)).rejects.toThrow(
    'createRotate: state is required to name members',
  )
  await expect(
    createRotate({ ...params, snapshot: { members: [], removed: [a], deny: [] } }),
  ).rejects.toThrow('createRotate: state is required to name members')
  const first = await createRotate({ ...params, state: initial })
  await expect(createRotate({ ...params, state: initial, prior: first.event })).rejects.toThrow(
    'createRotate: state does not match the prior event',
  )
  const invalid = { members: [{ ...a, did: short }], deny: [] }
  await expect(createRotate({ ...params, state: initial, snapshot: invalid })).rejects.toThrow(
    'createRotate: member DID must be a long form',
  )
  await expect(createReset({ ...root, gen: 1, snapshot: invalid })).rejects.toThrow(
    'createReset: member DID must be a long form',
  )
  await headOf([icp, await createRotate({ ...params, snapshot: { members: [], deny: [] } })])
})

const wrong = a.did.replace(short, normalizeDID(b.did))
test.each<[string, number, MemberEntry, string]>([
  ['missing', 1, { ...a, did: short }, SNAPSHOT_MEMBER_DOCUMENT_MISSING],
  ['repeated', 2, a, SNAPSHOT_MEMBER_DOCUMENT_REPEATED],
  ['wrong hash', 1, { ...a, did: wrong }, SNAPSHOT_MEMBER_DID_MISMATCH],
  ['wrong pin', 2, { ...a, did: short, key: b.key }, SNAPSHOT_MEMBER_DID_MISMATCH],
])('refuses %s', async (_, index, entry, reason) => {
  const chain: Array<SignedEvent> = [icp]
  if (index === 2) await append(chain, snapshot)
  const event = { ...(await append(chain, snapshot)), m: [entry] }
  const alg = 'ML-DSA-65-Ed25519'
  const { privateKey } = deriveKeyPair({
    seed: root.seed,
    path: authorityPath({ profile: 0, gen: 0, seq: index }),
    alg,
  })
  chain[index] = { event, sigs: await signEvent(event, [{ alg, privateKey }]) }
  expect(await foldLog({ did, input: { chain, events: [] } })).toEqual({ ok: false, reason, index })
})

test('short references support member signatures and key denials', async () => {
  const chain: Array<SignedEvent> = [icp]
  await append(chain, snapshot)
  expect((await append(chain, snapshot)).m?.[0]?.did).toBe(short)
  const head = await headOf(chain)
  const revoke = await createRevoke({
    did,
    head,
    parents: [head.epoch],
    signer: { member: { authorityPrivateKey: memberAuthorityPrivateKey(a.key), add: a.add } },
    target: 'did:key:zA',
  })
  const result = await foldLog({ did, input: { chain, events: [revoke] } })
  if (!result.ok) throw new Error(result.reason)
  expect(result.applied).toContain(digestOf(revoke.event))
  await append(chain, { ...snapshot, deny: [keyTarget(a.key)] })
  expect((await headOf(chain)).members.get(a.add)?.effective).toBe(false)
})

test('50 rotations with 10 members fit the handoff budget', async () => {
  const chain: Array<SignedEvent> = [icp]
  for (let i = 0; i < 50; i++) await append(chain, { members: entries, deny: [] })
  await headOf(chain)
  const bytes = Buffer.byteLength(JSON.stringify(chain.map((event) => JSON.stringify(event))))
  expect(bytes).toBeLessThanOrEqual(726_008)
}, 120_000)

test('a cached prefix leads to the same next rotation', async () => {
  const chain: Array<SignedEvent> = [icp]
  for (let i = 0; i < 5; i++) {
    await append(chain, i < 2 ? snapshot : { members: [a, b], deny: [] })
  }
  const scope = new ControllerFoldScope()
  const full = await scope.fold({ did, input: { chain, events: [] } })
  if (!full.ok) throw new Error(full.reason)
  const input = { chain: chain.slice(0, 3), events: [] }
  const cached = await scope.fold({ did, input })
  const fresh = await foldLog({ did, input })
  if (!cached.ok) throw new Error(cached.reason)
  if (!fresh.ok) throw new Error(fresh.reason)
  expect(cached.head).toEqual(fresh.head)
  const prior = chain[2]
  if (!prior) throw new Error('missing prior')
  const params = { ...writer, prior: prior.event, snapshot: { members: [a, b], deny: [] } }
  const next = await createRotate({ ...params, state: cached.head })
  expect(next.event).toEqual((await createRotate({ ...params, state: fresh.head })).event)
  expect(next.event).toEqual(chain[3]?.event)
})

test('a delta that names a member by short DID needs its prefix', async () => {
  const chain: Array<SignedEvent> = [icp]
  await append(chain, snapshot)
  expect((await append(chain, snapshot)).m?.[0]?.did).toBe(short)
  expect((await headOf(chain)).members.get(a.add)?.did).toBe(a.did)
  const delta = chain.slice(2)
  expect(await foldLog({ did, input: { chain: [icp, ...delta], events: [] } })).toEqual({
    ok: false,
    index: 1,
    reason: 'event does not chain to the previous digest',
  })
})
