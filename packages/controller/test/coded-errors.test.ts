import { expect, test } from 'vitest'

import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type SignedEvent,
} from '../src/events.js'
import {
  ADD_DID_MISMATCH,
  ADD_KEY_ALREADY_MEMBER,
  ADD_KEY_DENIED,
  ADD_KEY_IS_ROOT,
  ADD_NOT_ROOT,
  MEMBER_REVOKES_MEMBER,
  REVOKE_NAMES_ROOT_KEY,
  SELF_REMOVE,
  SELF_RENEW,
  TOO_MANY_FAILED_SIGNATURES,
  UNKNOWN_MEMBER,
} from '../src/fold-epoch.js'
import { PREVIOUS_DIGEST, RESET_SEQUENCE, SEQUENCE_GAP } from '../src/fold-error.js'
import {
  INTERNAL_FOLD_INVARIANT,
  RESET_HAS_TOMBSTONES,
  TOO_MANY_UNKNOWN_EVENTS,
} from '../src/fold-log.js'
import {
  ROTATE_NEEDS_SNAPSHOT,
  SNAPSHOT_DROPS_RETIRED_KEY,
  SNAPSHOT_MALFORMED,
  SNAPSHOT_MEMBER_DID_MISMATCH,
  SNAPSHOT_MEMBER_KEY_IS_ROOT,
} from '../src/fold-members.js'
import { authoritativeLog } from '../src/history.js'
import {
  createSubjectRevoke,
  epochHeads,
  isDetachedFoldReason,
  mergeLogs,
  pruneLog,
} from '../src/index.js'
import { MAX_EPOCH_EVENTS, MAX_LOG_EVENTS } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { LOG_FORKED, LOG_NOT_AUTHORITATIVE, LOG_UNFOLDABLE } from '../src/log.js'
import { LOG_TOO_LARGE, MALFORMED_LOG } from '../src/log-shape.js'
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

const detached = log(first, { ...next, event: { ...next.event, p: 'wrong' } })
const other = 'did:key:zOne'

test.each([
  {
    run: () => mergeLogs({ did, left: log(first, next), right: log(first, fork) }),
    message: `${LOG_FORKED}: ${did}`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_FORKED' },
  },
  {
    run: () =>
      mergeLogs({
        did,
        left: log(first),
        right: { chain: [first], events: Array(MAX_LOG_EVENTS + MAX_EPOCH_EVENTS + 2).fill(first) },
      }),
    message: `${LOG_TOO_LARGE}: ${did}`,
    code: 'KK02',
    data: { reason: 'CONTROLLER_LOG_TOO_LARGE' },
  },
  {
    run: () => pruneLog({ did, input: detached }),
    message: `${LOG_UNFOLDABLE}: ${did}: ${PREVIOUS_DIGEST} at event 1`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_DETACHED' },
  },
  {
    run: () => epochHeads({ did, log: detached }),
    message: `${PREVIOUS_DIGEST}: ${did}`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_DETACHED' },
  },
  {
    run: () =>
      createSubjectRevoke({ ...options, did, chain: detached.chain, events: [], subject: other }),
    message: PREVIOUS_DIGEST,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_DETACHED' },
  },
  {
    run: () =>
      resolver.resolve({ did: other, header: { keyPurpose: 'authority', kid: '#unknown' } }),
    message: `Unknown DID: ${other}`,
    code: 'KK08',
    data: { reason: 'CONTROLLER_UNKNOWN' },
  },
  {
    run: () => settle([first, next], log(first, fork)),
    message: `${LOG_FORKED}: ${did}`,
    code: 'KK06',
    data: { reason: 'CONTROLLER_LOG_FORKED' },
  },
  {
    run: () => settle([first], log(first, next)),
    message: `${LOG_NOT_AUTHORITATIVE}: ${did}`,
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
    message: `test: invalid log for ${did}: ${LOG_TOO_LARGE} at event -1`,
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
    reason: RESET_SEQUENCE,
  },
  {
    event: { ...next, event: { ...next.event, p: 'wrong' } },
    reason: PREVIOUS_DIGEST,
  },
  { event: { ...next, event: { ...next.event, s: 3 } }, reason: SEQUENCE_GAP },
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
  RESET_HAS_TOMBSTONES,
  'malformed event',
  'event names a different controller',
  'invalid reset',
  RESET_SEQUENCE,
  PREVIOUS_DIGEST,
  SEQUENCE_GAP,
  'invalid rotate',
  TOO_MANY_UNKNOWN_EVENTS,
  INTERNAL_FOLD_INVARIANT,
  'empty log',
  'first event must be an inception',
  'invalid inception',
  ADD_NOT_ROOT,
  ADD_KEY_IS_ROOT,
  ADD_DID_MISMATCH,
  ADD_KEY_DENIED,
  ADD_KEY_ALREADY_MEMBER,
  SELF_RENEW,
  SELF_REMOVE,
  UNKNOWN_MEMBER,
  MEMBER_REVOKES_MEMBER,
  REVOKE_NAMES_ROOT_KEY,
  TOO_MANY_FAILED_SIGNATURES,
  'event names a different generation',
  'invalid root signature',
  'signer is not a member of the causal state',
  'signer was removed in the causal state',
  'signer is denied in the causal state',
  'invalid member signature',
  'unknown epoch event type',
  'event lists a parent outside its epoch',
  'a parent is missing or was not applied',
  ROTATE_NEEDS_SNAPSHOT,
  SNAPSHOT_MALFORMED,
  SNAPSHOT_MEMBER_KEY_IS_ROOT,
  SNAPSHOT_MEMBER_DID_MISMATCH,
  SNAPSHOT_DROPS_RETIRED_KEY,
  LOG_TOO_LARGE,
  MALFORMED_LOG,
  'unknown critical event type: x',
  'unknown event type with no criticality flag: x',
  'rotate establishes a denied key: zKey',
])('classifies %s', (reason) => {
  expect(isDetachedFoldReason(reason)).toBe(/sequence|digest/.test(reason))
})
