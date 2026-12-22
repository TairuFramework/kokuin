import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { createInception, createRotate, didFromInception } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { chainHead } from './chain-head.js'
import { createMember } from './member-fixture.js'

const CONTROLLER_LOG_PAGE_BYTES = 65_536
const PAGE_BASE_BYTES = 64

test('rot with four long-form members fits the page budget', async () => {
  const seed = new Uint8Array(32).fill(1)
  const profile = 0
  const inception = await createInception({ seed, profile })
  const did = didFromInception(inception.event)
  const members = await Promise.all(
    [11, 12, 13, 14].map(async (fill) => ({
      ...(await createMember(fill)),
      add: digestOf(fill),
      lease: 100,
    })),
  )
  const rot = await createRotate({
    seed,
    profile,
    did,
    prior: inception.event,
    state: await chainHead(did, [inception]),
    snapshot: {
      members: members.map(({ did, key, add, lease }) => ({ did, key, add, lease })),
      deny: [],
    },
  })
  const size = new TextEncoder().encode(JSON.stringify(JSON.stringify(rot))).byteLength
  console.log(`rot size: ${size}; page bytes: ${PAGE_BASE_BYTES + size + 1}`)
  expect(PAGE_BASE_BYTES + size + 1).toBeLessThanOrEqual(CONTROLLER_LOG_PAGE_BYTES)
  expect((await foldLog({ did, input: { chain: [inception, rot], events: [] } })).ok).toBe(true)
})
