import { readFileSync } from 'node:fs'
import { decodePeer4, decodeSignedToken, signingKeysOf, verifyToken } from '@kokuin/token'
import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { ADD_DID_MISMATCH, foldEpochDetailed } from '../src/epoch.js'
import { createAdd } from '../src/epoch-events.js'
import { foldLog } from '../src/fold.js'
import type { ControllerLog } from '../src/log.js'

const grant = readFileSync(
  new URL('../../token/test/fixtures/reordered-member.jwt', import.meta.url),
  'utf8',
).trim()
const { payload } = decodeSignedToken<{
  iss: string
  sub: string
  mbr: { add: string; g: number }
}>(grant)
const { chain, events } = JSON.parse(
  readFileSync(new URL('./fixtures/member-hybrid.json', import.meta.url), 'utf8'),
).log as ControllerLog

test('the fold rejects a reordered member document with a matching pin', async () => {
  const did = payload.sub
  const initial = await foldLog({ did, input: { chain, events: [] } })
  if (!initial.ok) throw new Error(initial.reason)
  const original = events[0]?.event
  if (original?.t !== 'add') throw new Error('Missing add')
  expect(decodePeer4({ longForm: payload.iss }).doc).toEqual(
    decodePeer4({ longForm: original.did }).doc,
  )
  const added = await createAdd({
    seed: new Uint8Array(32).fill(71),
    profile: 0,
    did,
    head: initial.head,
    parents: [initial.head.epoch],
    member: { did: payload.iss, key: original.key, lease: original.lease },
  })
  const add = digestOf(added.event)
  expect(payload.mbr).toEqual({ add, g: 0 })
  const detail = await foldEpochDetailed({ did, chainStates: initial.states, events: [added] })
  if (!detail.ok) throw new Error(detail.reason)
  expect(detail.reasons.get(add)).toBe(ADD_DID_MISMATCH)
})

test('the same member grant has neither a resolvable issuer nor a usable authority key', async () => {
  await expect(
    verifyToken({ token: grant, payloadType: 'member-grant', atTime: 1800000001 }),
  ).rejects.toThrow(/Non-canonical/)
  expect(() => signingKeysOf({ did: payload.iss, relationship: 'assertionMethod' })).toThrow(
    /Non-canonical/,
  )
})
