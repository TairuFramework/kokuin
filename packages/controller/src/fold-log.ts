import { documentDenied } from '@kokuin/token'

import { digestOf, isCanonicalizable } from './canonical.js'
import {
  type InceptionEvent,
  type MemberEntry,
  type RotateEvent,
  type SignedEvent,
  type StateSnapshot,
  verifyInception,
  verifyReset,
  verifyRotate,
} from './events.js'
import { foldEpochResultWithTarget } from './fold-epoch.js'
import { createKeyTarget, ROTATE_NEEDS_SNAPSHOT, validateSnapshot } from './fold-members.js'
import type { ControllerFoldOptions } from './fold-types.js'
import { MAX_LOG_EVENTS } from './limits.js'
import { type ControllerLog, isControllerLog, LOG_TOO_LARGE, MALFORMED_LOG } from './log-shape.js'
import { snapshotLog } from './log-snapshot.js'
import type { MemberDocument } from './member-documents.js'

type InitFoldParams = { did: string; events: Array<SignedEvent>; options?: ControllerFoldOptions }

type FoldLogWithTargetParams = { params: FoldLogParams; target: (key: string) => string }

type StepEventParams = {
  did: string
  inception: InceptionEvent
  signed: SignedEvent
  prior: KeyState
  chain: ReadonlyArray<KeyState>
  target: (key: string) => string
} & ControllerFoldOptions

export const RESET_HAS_TOMBSTONES = 'reset must not carry removed incarnations'

export type MemberState = MemberEntry & { removed: boolean; effective: boolean }

export type AgreementRecord = { keyGen: number; keySeq: number; key: string }

export type KeyState = {
  did: string
  gen: number
  seq: number
  keyGen: number
  keySeq: number
  keys: Array<string>
  agreementHistory: Array<AgreementRecord>
  agreement: Array<string>
  next: Array<string>
  recovery: string
  deny: ReadonlySet<string>
  documents: ReadonlyMap<string, MemberDocument>
  members: ReadonlyMap<string, MemberState>
  tombstones?: ReadonlyMap<string, MemberEntry>
  epoch: string
  saturated: boolean
  digest: string
}

export type FoldResult =
  | {
      ok: true
      states: Array<KeyState>
      head: KeyState
      applied: Array<string>
      pending: number
      rejected: number
    }
  | { ok: false; reason: string; index: number }

function fail(reason: string, index: number): FoldResult {
  return { ok: false, reason, index }
}

const MALFORMED_EVENT = 'malformed event'

function isSignedEventShape(value: unknown): value is SignedEvent {
  if (value == null || typeof value !== 'object') {
    return false
  }
  const signed = value as Partial<SignedEvent>
  if (signed.event == null || typeof signed.event !== 'object') {
    return false
  }
  if (!Array.isArray(signed.sigs) || signed.sigs.some((sig) => typeof sig !== 'string')) {
    return false
  }
  if (signed.recoveryKey !== undefined && typeof signed.recoveryKey !== 'string') {
    return false
  }
  return isCanonicalizable({ value: signed.event })
}

type StepOutcome =
  { status: 'ok'; state: KeyState; skipped?: boolean } | { status: 'fail'; reason: string }

async function stepEvent({
  did,
  inception,
  signed,
  prior,
  chain,
  target,
  ...options
}: StepEventParams): Promise<StepOutcome> {
  if (!isSignedEventShape(signed)) {
    return { status: 'fail', reason: MALFORMED_EVENT }
  }
  const event = signed.event

  if (event.i !== did) {
    return { status: 'fail', reason: 'event names a different controller' }
  }

  if (event.t === 'rot') {
    const rot = signed as SignedEvent<RotateEvent>
    const isReset = rot.event.g > prior.gen

    if (isReset) {
      if (!Number.isSafeInteger(rot.event.g) || rot.event.g < 1) {
        return { status: 'fail', reason: 'invalid reset' }
      }
      if ('u' in rot.event) {
        return { status: 'fail', reason: RESET_HAS_TOMBSTONES }
      }
      if (rot.event.s !== 0) {
        return { status: 'fail', reason: 'reset must restart the sequence' }
      }
      if (!(await verifyReset({ ...options, signed: rot, inception }))) {
        return { status: 'fail', reason: 'invalid reset' }
      }
    } else {
      if (rot.event.p !== prior.digest) {
        return { status: 'fail', reason: 'event does not chain to the previous digest' }
      }
      if (rot.event.g !== prior.gen || rot.event.s !== prior.seq + 1) {
        return { status: 'fail', reason: 'sequence gap' }
      }
      if (
        !(await verifyRotate({
          ...options,
          signed: rot,
          prior: { digest: prior.digest, n: prior.next },
        }))
      ) {
        return { status: 'fail', reason: 'invalid rotate' }
      }
    }

    if (!isReset && (rot.event.m == null || rot.event.d == null)) {
      return { status: 'fail', reason: ROTATE_NEEDS_SNAPSHOT }
    }
    if (rot.event.u !== undefined && (rot.event.m == null || rot.event.d == null)) {
      return { status: 'fail', reason: ROTATE_NEEDS_SNAPSHOT }
    }
    const signedSnapshot: StateSnapshot =
      rot.event.m == null
        ? { members: [], deny: [] }
        : { members: rot.event.m, removed: rot.event.u, deny: rot.event.d ?? [] }

    const generation = isReset ? [] : chain.filter((state) => state.gen === prior.gen)
    const generationKeys = new Set([...rot.event.k, ...rot.event.ka])
    const generationCommitments = new Set(rot.event.n)
    for (const state of generation) {
      for (const key of [...state.keys, ...state.agreement]) generationKeys.add(key)
      for (const commitment of state.next) generationCommitments.add(commitment)
    }
    const tombstones = new Set<string>()
    if (!isReset) {
      const generationTargets = new Set([...generationKeys].map(target))
      for (const entry of prior.deny) {
        if (generationTargets.has(entry)) tombstones.add(entry)
      }
    }
    const resolved = validateSnapshot({
      snapshot: signedSnapshot,
      carried: isReset ? new Map() : prior.documents,
      generationKeys: [...generationKeys],
      generationCommitments: [...generationCommitments],
      recovery: prior.recovery,
      tombstones,
    })
    if (!resolved.ok) {
      return { status: 'fail', reason: resolved.reason }
    }
    const { snapshot, documents } = resolved

    const denyAfter = new Set(snapshot.deny)
    const establishedButDenied = snapshot.deny.find(
      (entry) =>
        [...rot.event.k, ...rot.event.ka].some((key) => target(key) === entry) ||
        rot.event.n.some((digest) => `#${digest}` === entry) ||
        `#${prior.recovery}` === entry,
    )
    if (establishedButDenied != null) {
      return {
        status: 'fail',
        reason: `rotate establishes a denied key: ${[...rot.event.k, ...rot.event.ka].find((key) => target(key) === establishedButDenied) ?? establishedButDenied}`,
      }
    }

    const members = new Map<string, MemberState>()
    for (const { did: memberDID, key, add, lease } of snapshot.members) {
      const entry: MemberEntry = { did: memberDID, key, add, lease }
      const denied = documentDenied({ deny: new Set(snapshot.deny), did: memberDID })
      members.set(add, { ...entry, removed: false, effective: !denied })
    }
    const memberTombstones = new Map<string, MemberEntry>()
    for (const { did: memberDID, key, add, lease } of snapshot.removed ?? []) {
      memberTombstones.set(add, { did: memberDID, key, add, lease })
    }

    const digest = digestOf(rot.event)
    return {
      status: 'ok',
      state: {
        did,
        gen: rot.event.g,
        seq: rot.event.s,
        keyGen: rot.event.g,
        keySeq: isReset ? 0 : prior.keySeq + 1,
        keys: rot.event.k,
        agreement: rot.event.ka,
        agreementHistory: [
          ...prior.agreementHistory,
          ...rot.event.ka.map((key) => ({
            keyGen: rot.event.g,
            keySeq: isReset ? 0 : prior.keySeq + 1,
            key,
          })),
        ],
        next: rot.event.n,
        recovery: prior.recovery,
        deny: denyAfter,
        documents,
        members,
        tombstones: memberTombstones,
        epoch: digest,
        saturated: false,
        digest,
      },
    }
  }

  if (event.p !== prior.digest) {
    return { status: 'fail', reason: 'event does not chain to the previous digest' }
  }

  if (event.crit !== false) {
    return {
      status: 'fail',
      reason: event.crit
        ? `unknown critical event type: ${String(event.t)}`
        : `unknown event type with no criticality flag: ${String(event.t)}`,
    }
  }

  if (event.g !== prior.gen || event.s !== prior.seq + 1) {
    return { status: 'fail', reason: 'sequence gap' }
  }

  return { status: 'ok', state: { ...prior, digest: prior.digest }, skipped: true }
}

export const MAX_SKIPPED_SLACK = 8

export const TOO_MANY_UNKNOWN_EVENTS = 'too many unknown events'

export const INTERNAL_FOLD_INVARIANT = 'internal fold invariant: missing event or prior state'

function skipBudget(): { understood(): void; skip(): boolean } {
  let understood = 1
  let skipped = 0
  return {
    understood() {
      understood++
    },
    skip() {
      skipped++
      return skipped <= understood + MAX_SKIPPED_SLACK
    },
  }
}

type FoldInit =
  | { ok: true; inception: InceptionEvent; states: Array<KeyState> }
  | { ok: false; result: FoldResult }

async function initFold({ did, events, options = {} }: InitFoldParams): Promise<FoldInit> {
  if (!Array.isArray(events)) {
    return { ok: false, result: fail(MALFORMED_LOG, 0) }
  }
  if (events.length === 0) {
    return { ok: false, result: fail('empty log', 0) }
  }

  if (!isSignedEventShape(events[0])) {
    return { ok: false, result: fail(MALFORMED_EVENT, 0) }
  }
  const first = events[0] as SignedEvent<InceptionEvent>
  if (first.event.t !== 'icp') {
    return { ok: false, result: fail('first event must be an inception', 0) }
  }
  if (!(await verifyInception({ ...options, signed: first, did }))) {
    return { ok: false, result: fail('invalid inception', 0) }
  }

  return {
    ok: true,
    inception: first.event,
    states: [
      {
        did,
        gen: first.event.g,
        seq: first.event.s,
        keyGen: first.event.g,
        keySeq: 0,
        keys: first.event.k,
        agreement: first.event.ka,
        agreementHistory: first.event.ka.map((key) => ({ keyGen: first.event.g, keySeq: 0, key })),
        next: first.event.n,
        recovery: first.event.r,
        deny: new Set<string>(),
        documents: new Map(),
        members: new Map<string, MemberState>(),
        tombstones: new Map<string, MemberEntry>(),
        epoch: digestOf(first.event),
        saturated: false,
        digest: digestOf(first.event),
      },
    ],
  }
}

type FoldChainParams = ControllerFoldOptions & {
  did: string
  events: Array<SignedEvent>
  target: (key: string) => string
}

async function foldChain({
  did,
  events,
  target,
  ...options
}: FoldChainParams): Promise<
  { ok: true; states: Array<KeyState> } | { ok: false; result: FoldResult }
> {
  const init = await initFold({ did, events, options })
  if (!init.ok) {
    return init
  }
  const { inception, states } = init
  const budget = skipBudget()
  for (let i = 1; i < events.length; i++) {
    const prior = states[i - 1]
    if (prior === undefined) {
      return { ok: false, result: fail(INTERNAL_FOLD_INVARIANT, i) }
    }
    const outcome = await stepEvent({
      ...options,
      did,
      inception,
      signed: events[i] as SignedEvent,
      prior,
      chain: states,
      target,
    })
    if (outcome.status === 'fail') {
      return { ok: false, result: fail(outcome.reason, i) }
    }
    if (outcome.skipped) {
      if (!budget.skip()) {
        return { ok: false, result: fail(TOO_MANY_UNKNOWN_EVENTS, i) }
      }
    } else {
      budget.understood()
    }
    states.push(outcome.state)
  }

  return { ok: true, states }
}

export type FoldLogParams = { did: string; input: ControllerLog } & ControllerFoldOptions

export async function foldLog(params: FoldLogParams): Promise<FoldResult> {
  return foldLogWithTarget({ params, target: createKeyTarget() })
}

export async function foldLogWithTarget({
  params: { input, did, foldScope, ...options },
  target,
}: FoldLogWithTargetParams): Promise<FoldResult> {
  if (!isControllerLog(input)) {
    return fail(MALFORMED_LOG, 0)
  }
  if (input.events.length > MAX_LOG_EVENTS) {
    return fail(LOG_TOO_LARGE, -1)
  }
  if (foldScope != null) return foldScope.fold({ input, did, ...options })
  const log = snapshotLog(input)
  const chain = await foldChain({ did, events: log.chain, target, ...options })
  if (!chain.ok) {
    return chain.result
  }
  const { states } = chain
  const merged = await foldEpochResultWithTarget({
    params: { ...options, did, chainStates: states, events: log.events },
    target,
  })
  if (!merged.ok) {
    return fail(merged.reason, -1)
  }
  return {
    ok: true,
    states,
    head: withChainDocuments(merged.head, states),
    applied: merged.applied,
    pending: merged.pending,
    rejected: merged.rejected,
  }
}

export function withChainDocuments(head: KeyState, states: Array<KeyState>): KeyState {
  return { ...head, documents: states.at(-1)?.documents ?? head.documents }
}

export type KeyStateAtParams = { result: FoldResult; position: number }

export function keyStateAt({ position, result }: KeyStateAtParams): KeyState | undefined {
  return result.ok ? result.states[position] : undefined
}

export type SnapshotOfParams = {
  state: KeyState
  deny?: Iterable<string>
  members?: Iterable<string>
}

export function snapshotOf({ state, deny, members: dropMembers }: SnapshotOfParams): StateSnapshot {
  const droppedDeny = new Set(deny ?? [])
  const droppedMembers = new Set(dropMembers ?? [])
  const members: Array<MemberEntry> = []
  const removed: Array<MemberEntry> = []
  for (const member of state.members.values()) {
    if (droppedMembers.has(member.add)) continue
    const entries = member.removed ? removed : members
    entries.push({ did: member.did, key: member.key, add: member.add, lease: member.lease })
  }
  for (const member of state.tombstones?.values() ?? []) {
    if (droppedMembers.has(member.add)) continue
    removed.push({ did: member.did, key: member.key, add: member.add, lease: member.lease })
  }
  return {
    members,
    ...(removed.length > 0 ? { removed } : {}),
    deny: [...state.deny].filter((entry) => !droppedDeny.has(entry)),
  }
}
