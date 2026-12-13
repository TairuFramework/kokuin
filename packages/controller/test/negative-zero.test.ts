import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

import { isMemberEntry } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { type ControllerLog, isControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'

const fixture: { did: string; log: ControllerLog } = JSON.parse(
  readFileSync(new URL('./unknown-fields.json', import.meta.url), 'utf8'),
)
const cases: Array<{ name: string; path: Array<string | number>; type: string; value?: unknown }> =
  JSON.parse(readFileSync(new URL('./negative-zero.json', import.meta.url), 'utf8'))

test.each(cases)('refuses negative zero in $name at admission', async ({ path, type, value }) => {
  const log = structuredClone(fixture.log)
  let target: unknown = log
  for (const key of path.slice(0, 2)) target = (target as Record<string | number, unknown>)[key]
  const wrapper = target as { event: Record<string, unknown> }
  wrapper.event.t = type
  if (type === 'nop') {
    for (const key of ['k', 'ka', 'n', 'kt', 'nt', 'r']) delete wrapper.event[key]
  } else if (type === 'ren') {
    delete wrapper.event.did
    delete wrapper.event.key
    wrapper.event.add = 'zAdd'
  } else if (type === 'rmv') {
    delete wrapper.event.x
    wrapper.event.add = 'zAdd'
  }
  expect(isControllerLog(log)).toBe(true)
  if (path.includes('u')) wrapper.event.u = structuredClone(wrapper.event.m)
  target = wrapper
  for (const key of path.slice(2, -1)) target = (target as Record<string | number, unknown>)[key]
  const field = path.at(-1)
  if (field === undefined) throw new Error('missing field')
  ;(target as Record<string | number, unknown>)[field] = value ?? JSON.parse('-0')
  expect(isControllerLog(log)).toBe(false)
  for (const foldScope of [undefined, new ControllerFoldScope()]) {
    expect(await foldLog({ did: fixture.did, input: log, foldScope })).toEqual({
      ok: false,
      reason: 'malformed log',
      index: 0,
    })
    const resolver = createControllerResolver({ loadLog: async () => log, foldScope })
    await expect(resolver.resolveDenySet?.(fixture.did)).rejects.toThrow(
      `Controller resolver: invalid log for ${fixture.did}: malformed log at event 0`,
    )
  }
})

test('zero generation stays valid before and after a negative-zero admission attempt', async () => {
  const log = structuredClone(fixture.log)
  const inception = log.chain[0]
  if (inception === undefined) throw new Error('missing inception')
  inception.event.g = -0
  for (const negativeFirst of [false, true]) {
    const foldScope = new ControllerFoldScope()
    for (const input of negativeFirst ? [log, fixture.log] : [fixture.log, log]) {
      const result = await foldLog({ did: fixture.did, input, foldScope })
      if (input === log) {
        expect(result).toEqual({ ok: false, reason: 'malformed log', index: 0 })
      } else {
        expect(isControllerLog(input)).toBe(true)
        expect(result.ok).toBe(true)
        if (!result.ok) throw new Error(result.reason)
        expect(Object.is(result.states[0]?.gen, 0)).toBe(true)
      }
    }
  }
})

test('member leases refuse negative zero without normalising it', () => {
  const member = { did: 'did:key:zMember', key: 'zKey', add: 'zAdd', lease: 0 }
  expect(isMemberEntry(member)).toBe(true)
  member.lease = JSON.parse('-0')
  expect(isMemberEntry(member)).toBe(false)
  expect(Object.is(member.lease, -0)).toBe(true)
})
