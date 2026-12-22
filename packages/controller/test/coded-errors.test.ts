import { expect, test } from 'vitest'

import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type SignedEvent,
} from '../src/events.js'
import { authoritativeLog } from '../src/history.js'
import { isDetachedFoldReason } from '../src/index.js'
import { MAX_LOG_EVENTS } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'

const options = { seed: new Uint8Array(32).fill(3), profile: 0 }
const first = await createInception(options)
const did = didFromInception(first.event)
const rotate = async (deny: Array<string>) => {
  return await createRotate({
    ...options,
    did,
    prior: first.event,
    snapshot: { members: [], deny },
  })
}
const next = await rotate([])
const fork = await rotate(['did:key:zOne'])
const reset = await createReset({ ...options, gen: 1 })
const log = (...chain: Array<SignedEvent>) => ({ chain, events: [] })
const settle = (chain: Array<SignedEvent>, seen?: ControllerLog) => {
  return authoritativeLog({ did, context: 'test', loaded: log(...chain), seen })
}
const resolver = createControllerResolver({ loadLog: async () => undefined })

test.each([
  {
    run: () => settle([first, next], log(first, fork)),
    message: `the loaded log and the one already seen are a fork: ${did}`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_FORKED' },
  },
  {
    run: () => settle([first], log(first, next)),
    message: `the loaded log does not supersede the one already seen: ${did}`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_NOT_AUTHORITATIVE' },
  },
  {
    run: () => {
      return authoritativeLog({
        did,
        context: 'test',
        seen: undefined,
        loaded: { chain: [first], events: Array(MAX_LOG_EVENTS + 1).fill(first) },
      })
    },
    message: `test: invalid log for ${did}: controller log exceeds request limits at event -1`,
    code: 'KK02',
    data: { reason: 'CONTROLLER_LOG_TOO_LARGE' },
  },
  {
    run: () => resolver.resolve({ did, header: { keyPurpose: 'authority', kid: '#unknown' } }),
    message: `Unknown DID: ${did}`,
    code: 'KK08',
    data: { reason: 'CONTROLLER_UNKNOWN' },
  },
])('$message', async ({ run, ...expected }) => {
  await expect(run()).rejects.toMatchObject(expected)
})

test.each([
  {
    event: { ...reset, event: { ...reset.event, s: 1 } },
    reason: 'reset must restart the sequence',
  },
  {
    event: { ...next, event: { ...next.event, p: 'wrong' } },
    reason: 'event does not chain to the previous digest',
  },
  { event: { ...next, event: { ...next.event, s: 3 } }, reason: 'sequence gap' },
])('$reason', async ({ event, reason }) => {
  await expect(settle([first, event])).rejects.toMatchObject({
    message: `test: invalid log for ${did}: ${reason} at event 1`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_DETACHED' },
  })
})

test('invalid inception signature stays plain', async () => {
  await expect(settle([{ ...first, sigs: next.sigs }])).rejects.toMatchObject({
    name: 'Error',
    message: `test: invalid log for ${did}: invalid inception at event 0`,
  })
})

test.each([
  'reset must not carry removed incarnations',
  'malformed event',
  'event names a different controller',
  'invalid reset',
  'reset must restart the sequence',
  'event does not chain to the previous digest',
  'sequence gap',
  'invalid rotate',
  'too many unknown events',
  'internal fold invariant: missing event or prior state',
  'empty log',
  'first event must be an inception',
  'invalid inception',
  'only root may add a member',
  'member key is a root key',
  'member DID does not carry its key',
  'member is denied in the causal state',
  'member key is already an effective member',
  'a member may not renew itself',
  'a member may not remove itself',
  'target is not a member of the causal state',
  'a member may not revoke a member',
  'revoke targets a key the chain publishes',
  'controller log exceeds request limits: too many signatures fail to verify',
  'event names a different generation',
  'invalid root signature',
  'signer is not a member of the causal state',
  'signer was removed in the causal state',
  'signer is denied in the causal state',
  'invalid member signature',
  'unknown epoch event type',
  'event lists a parent outside its epoch',
  'a parent is missing or was not applied',
  'rotate carries no state snapshot',
  'malformed state snapshot',
  'snapshot member key is a root key',
  'snapshot member DID does not carry its key',
  'snapshot drops a retired key denial',
  'controller log exceeds request limits',
  'malformed log',
  'unknown critical event type: x',
  'unknown event type with no criticality flag: x',
  'rotate establishes a denied key: zKey',
])('classifies %s', (reason) => {
  expect(isDetachedFoldReason(reason)).toBe(/sequence|digest/.test(reason))
})
