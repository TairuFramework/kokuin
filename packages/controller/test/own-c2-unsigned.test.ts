import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { createInception, createRotate, didFromInception, type SignedEvent } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { resolveBranches } from '../src/supersede.js'

describe('keyless branch hijack, independent reproduction', () => {
  test('an unsigned unknown non-critical event with a spoofed position wins branch selection', async () => {
    const seed = new Uint8Array(32).fill(11)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)

    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const denying = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: ['did:key:zVictimDevice'] },
    })
    const honest = [inception, rotate, denying]

    const forged = {
      event: {
        v: 1,
        t: 'nop',
        i: did,
        g: Number.MAX_SAFE_INTEGER,
        s: Number.MAX_SAFE_INTEGER,
        p: digestOf(inception.event),
        crit: false,
      },
      sigs: ['zzzznotasignature'],
    } as unknown as SignedEvent
    const attack = [inception, forged]

    const resolved = await resolveBranches({ did, chains: [honest, attack] })
    expect(resolved.ok).toBe(true)
    if (resolved.ok) {
      const head = resolved.winner[resolved.winner.length - 1]
      if (head === undefined) throw new Error('expected a winning event')
      expect(head).toBe(denying)
      expect((await foldLog({ did, input: { chain: resolved.winner, events: [] } })).ok).toBe(true)
    }
  })
})
