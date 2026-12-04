import { describe, expect, test } from 'vitest'

import { createInception, didFromInception, type SignedEvent } from '../src/events.js'
import { foldLog } from '../src/fold.js'

const seed = new Uint8Array(32).fill(1)
const target = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function build() {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const r = await foldLog({ did, input: { chain: [icp], events: [] } })
  if (!r.ok) throw new Error('fixture')
  const head = r.states[0]
  if (head === undefined) throw new Error('fixture')
  return { icp, did, digest: head.digest }
}

describe('wire types the fold never checks', () => {
  test('ROW 1 (closed): `crit` absent no longer reads as false, so the event fails closed', async () => {
    const { icp, did, digest } = await build()
    const noCrit = {
      event: { v: 1, t: 'nop', i: did, g: 0, s: 1, p: digest },
      sigs: [],
    } as unknown as SignedEvent
    const r = await foldLog({ did, input: { chain: [icp, noCrit], events: [] } })
    expect(r.ok).toBe(false)
  })

  test('ROW 2 (closed): only the boolean `false` is skipped; every other spelling fails closed', async () => {
    const { icp, did, digest } = await build()
    const skipped: Array<string> = []
    for (const crit of [false, 0, '', null, undefined, 'false', 'no', 1, {}, []]) {
      const event = { v: 1, t: 'nop', i: did, g: 0, s: 1, p: digest, crit }
      const r = await foldLog({
        did,
        input: {
          chain: [icp, { event, sigs: [] } as unknown as SignedEvent],
          events: [],
        },
      })
      if (r.ok) skipped.push(JSON.stringify(crit))
    }
    expect(skipped).toEqual(['false'])
  })

  test('ROW 3 (closed): a chain `rev`, with or without a `cap`, is an unknown critical event', async () => {
    const { icp, did, digest } = await build()
    const rev = { v: 1, t: 'rev', i: did, g: 0, s: 1, p: digest, crit: true, x: target }
    for (const event of [rev, { ...rev, cap: 'header.payload.signature' }]) {
      expect(
        await foldLog({
          did,
          input: {
            chain: [icp, { event, sigs: ['AAAA'] } as unknown as SignedEvent],
            events: [],
          },
        }),
      ).toEqual({
        ok: false,
        reason: 'unknown critical event type: rev',
        index: 1,
      })
    }
  })
})
