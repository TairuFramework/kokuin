import { afterEach, expect, test, vi } from 'vitest'

import { createRevoke } from '../src/epoch-events.js'
import * as events from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { createMember } from './member-fixture.js'

afterEach(() => vi.restoreAllMocks())

for (const deny of [[], ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK']]) {
  test(`key target work is linear with ${deny.length} denials`, async () => {
    const seed = new Uint8Array(32).fill(93)
    const inception = await events.createInception({ seed, profile: 0 })
    const did = events.didFromInception(inception.event)
    const chain: Array<events.SignedEvent> = [inception]
    const rotations = 8
    for (let i = 0; i < rotations; i++) {
      const prior = chain.at(-1)
      if (prior == null) throw new Error('Missing prior')
      chain.push(
        await events.createRotate({
          seed,
          profile: 0,
          did,
          prior: prior.event,
          snapshot: { members: [], deny },
        }),
      )
    }
    const target = vi.spyOn(events, 'keyTarget')
    expect((await foldLog({ did, input: { chain, events: [] } })).ok).toBe(true)
    const keys = target.mock.calls.map(([key]) => key)
    expect(keys.length).toBeLessThanOrEqual(2 * (rotations + 1))
    expect(new Set(keys).size).toBe(keys.length)
  })
}

test('retained member targets are computed once across rotations and multiple denials', async () => {
  const seed = new Uint8Array(32).fill(93)
  const inception = await events.createInception({ seed, profile: 0 })
  const did = events.didFromInception(inception.event)
  const member = await createMember(42)
  const chain: Array<events.SignedEvent> = [inception]
  for (let i = 0; i < 8; i++) {
    const prior = chain.at(-1)
    if (prior == null) throw new Error('Missing prior')
    chain.push(
      await events.createRotate({
        seed,
        profile: 0,
        did,
        prior: prior.event,
        snapshot: {
          members: [
            { did: member.did, key: member.key, add: events.keyTarget(member.key), lease: 1000 },
          ],
          deny: ['did:key:unrelated-a', 'did:key:unrelated-b', 'did:key:unrelated-c'],
        },
      }),
    )
  }
  const target = vi.spyOn(events, 'keyTarget')
  for (const foldScope of [undefined, new ControllerFoldScope()]) {
    target.mockClear()
    const result = await foldLog({ did, input: { chain, events: [] }, foldScope })
    expect(result.ok).toBe(true)
    if (!result.ok) throw new Error(result.reason)
    expect([...result.head.members.values()].map((entry) => entry.effective)).toEqual([true])
    const keys = target.mock.calls.map(([key]) => key)
    expect(keys.filter((key) => key === member.key)).toHaveLength(1)
    expect(keys.length).toBe(new Set(keys).size)
    const revoke = await createRevoke({
      did,
      head: result.head,
      parents: [result.head.epoch],
      signer: { root: { seed, profile: 0 } },
      target: 'did:key:another-denial',
    })
    target.mockClear()
    expect(
      (
        await foldLog({
          did,
          input: { chain, events: [revoke] },
          foldScope: foldScope == null ? undefined : new ControllerFoldScope(),
        })
      ).ok,
    ).toBe(true)
    const withEpoch = target.mock.calls.map(([key]) => key)
    expect(withEpoch.filter((key) => key === member.key)).toHaveLength(1)
    expect(withEpoch.length).toBe(new Set(withEpoch).size)
  }
})
