import { afterEach, expect, test, vi } from 'vitest'

import * as events from '../src/events.js'
import { foldLog } from '../src/fold.js'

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
