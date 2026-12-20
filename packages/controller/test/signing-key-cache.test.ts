import * as token from '@kokuin/token'
import { afterEach, expect, test, vi } from 'vitest'

import { createInception, createRotate, didFromInception, keyTarget } from '../src/events.js'
import { clearFoldMemo } from '../src/fold-memo.js'
import { decodeKey } from '../src/keys.js'
import { digestControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'

vi.mock('@kokuin/token', async (importOriginal) => {
  const actual = await importOriginal<typeof token>()
  return { ...actual, decodeMultibase: vi.fn(actual.decodeMultibase) }
})

afterEach(() => {
  clearFoldMemo()
  vi.clearAllMocks()
})

test('decodes each selected signing key once in a memoized fold', async () => {
  const seed = new Uint8Array(32).fill(73)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const rotation = await createRotate({
    seed,
    profile: 0,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [] },
  })
  const current = rotation.event.k[0]
  const historic = inception.event.k[0]
  if (current === undefined || historic === undefined) throw new Error('missing fixture key')
  const expected = decodeKey(current).publicKey
  const loaded = digestControllerLog({ chain: [inception, rotation], events: [] })
  const resolver = createControllerResolver({ loadLog: async () => loaded })
  const params = { did, header: { keyPurpose: 'authority' as const, kid: keyTarget(current) } }
  const first = await resolver.resolve(params)
  expect(first.publicKey).toEqual(expected)
  first.publicKey.fill(0)
  vi.mocked(token.decodeMultibase).mockClear()

  const second = await resolver.resolve(params)
  expect(second.publicKey).toEqual(expected)
  expect(token.decodeMultibase).not.toHaveBeenCalled()

  const old = { did, header: { keyPurpose: 'authority' as const, kid: keyTarget(historic) } }
  const resolveHistoric = resolver.resolveHistoric
  if (resolveHistoric === undefined) throw new Error('missing historic resolver')
  await resolveHistoric(old)
  expect(token.decodeMultibase).toHaveBeenCalledExactlyOnceWith(historic)
  vi.mocked(token.decodeMultibase).mockClear()
  await resolveHistoric(old)
  expect(token.decodeMultibase).not.toHaveBeenCalled()

  clearFoldMemo()
  await resolver.resolve(params)
  expect(token.decodeMultibase).toHaveBeenCalledWith(current)
})
