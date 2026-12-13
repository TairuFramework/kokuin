import { digestOf } from './canonical.js'
import { DEFAULT_EPOCH_LIMITS, type EpochLimits, foldEpochDetailed } from './epoch.js'
import { type EpochEvent, isEpochEventShape } from './epoch-events.js'
import type { SignedEvent } from './events.js'
import { type FoldResult, foldLog, type KeyState } from './fold.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import { MAX_EPOCH_EVENTS, MAX_EVENT_PARENTS, MAX_LOG_EVENTS } from './limits.js'
import { snapshotLog } from './log-snapshot.js'
import { resolveBranches } from './supersede.js'
import { hasOnlyWireFields } from './wire-fields.js'

type FoldHeldParams = {
  did: string
  log: ControllerLog
  limits?: Partial<EpochLimits>
} & ControllerFoldOptions
type WithEpochParams = {
  did: string
  states: Array<KeyState>
  events: Array<unknown>
  limits?: Partial<EpochLimits>
  trusted?: Array<unknown>
} & ControllerFoldOptions
type SettledChainParams = {
  did: string
  a: Array<SignedEvent>
  b: Array<SignedEvent>
} & ControllerFoldOptions
export type MergeLogsParams = {
  did: string
  left: ControllerLog
  right: ControllerLog
} & ControllerFoldOptions

export type ControllerLog = { chain: Array<SignedEvent>; events: Array<SignedEvent<EpochEvent>> }

export type DigestedControllerLog = { log: ControllerLog; digest: string }

export function digestControllerLog(log: ControllerLog): DigestedControllerLog {
  return { log, digest: digestOf(log) }
}

export function isDigestedControllerLog(
  value: ControllerLog | DigestedControllerLog,
): value is DigestedControllerLog {
  if (value == null || typeof value !== 'object' || isControllerLog(value)) return false
  const { log, digest } = value as Partial<Record<keyof DigestedControllerLog, unknown>>
  return typeof log === 'object' && log !== null && typeof digest === 'string'
}

export const LOG_TOO_LARGE = 'controller log exceeds request limits'

const MAX_HELD_EVENTS = MAX_EPOCH_EVENTS + 1 + MAX_LOG_EVENTS

export const MALFORMED_LOG = 'malformed log'

export function isControllerLog(value: unknown): value is ControllerLog {
  if (value == null || typeof value !== 'object') {
    return false
  }
  const log = value as Partial<Record<keyof ControllerLog, unknown>>
  return (
    Object.keys(value).every((key) => key === 'chain' || key === 'events') &&
    Array.isArray(log.chain) &&
    Array.isArray(log.events) &&
    log.chain.every(hasOnlyWireFields) &&
    log.events.every(hasOnlyWireFields)
  )
}

export const LOG_NOT_AUTHORITATIVE = 'the loaded log does not supersede the one already seen'

export const LOG_FORKED = 'the loaded log and the one already seen are a fork'

export const LOG_UNFOLDABLE = 'no controller log chain folds'

export type HeldFold = {
  result: Extract<FoldResult, { ok: true }>
  authentic: ReadonlyMap<string, SignedEvent<EpochEvent>>
}

export async function foldHeld({
  did,
  log: suppliedLog,
  limits,
  ...options
}: FoldHeldParams): Promise<HeldFold | Extract<FoldResult, { ok: false }>> {
  if (!isControllerLog(suppliedLog)) {
    return { ok: false, reason: MALFORMED_LOG, index: 0 }
  }
  if (suppliedLog.events.length > MAX_HELD_EVENTS) {
    return { ok: false, reason: LOG_TOO_LARGE, index: -1 }
  }
  const log = snapshotLog(suppliedLog)
  const chain = await foldLog({ ...options, did, input: { chain: log.chain, events: [] } })
  if (!chain.ok) {
    return chain
  }
  return await withEpoch({
    ...options,
    did,
    states: chain.states,
    events: log.events,
    limits,
    trusted: undefined,
  })
}

export async function withEpoch({
  did,
  states,
  events,
  limits,
  trusted,
  ...options
}: WithEpochParams): Promise<HeldFold | Extract<FoldResult, { ok: false }>> {
  const merged = await foldEpochDetailed({
    ...options,
    did,
    chainStates: states,
    events,
    limits,
    trusted,
  })
  if (!merged.ok) {
    return { ok: false, reason: merged.reason, index: -1 }
  }
  return {
    result: {
      ok: true,
      states,
      head: merged.head,
      applied: merged.applied,
      pending: merged.pending,
      rejected: merged.rejected,
    },
    authentic: merged.authentic,
  }
}

export type EpochHeadsParams = { did: string; log: ControllerLog } & ControllerFoldOptions

export async function epochHeads({
  log,
  did,
  ...options
}: EpochHeadsParams): Promise<Array<string>> {
  const held = await foldHeld({ ...options, did, log, limits: undefined })
  if ('ok' in held) {
    throw new Error(`${held.reason}: ${did}`)
  }
  const { result, authentic } = held
  const named = new Set<string>()
  for (const digest of result.applied) {
    for (const parent of authentic.get(digest)?.event.p ?? []) {
      named.add(parent)
    }
  }
  const heads = result.applied.filter((digest) => !named.has(digest)).sort()
  return heads.length === 0 ? [result.head.epoch] : heads.slice(0, MAX_EVENT_PARENTS)
}

export function appliedCopies(
  { result, authentic }: HeldFold,
  limits?: Partial<EpochLimits>,
): Array<SignedEvent<EpochEvent>> {
  const maxEvents = limits?.MAX_EPOCH_EVENTS ?? DEFAULT_EPOCH_LIMITS.MAX_EPOCH_EVENTS
  const keep = result.head.saturated ? result.applied.slice(0, maxEvents + 1) : result.applied
  const kept: Array<SignedEvent<EpochEvent>> = []
  for (const digest of keep) {
    const copy = authentic.get(digest)
    if (copy !== undefined) {
      kept.push({ event: copy.event, sigs: [...copy.sigs] })
    }
  }
  return kept
}

function sameSignatures(a: Array<string>, b: Array<string>): boolean {
  return a.length === b.length && a.every((sig, i) => sig === b[i])
}

export async function retainChainHistory({
  did,
  a: winner,
  b: other,
  ...options
}: SettledChainParams): Promise<Array<SignedEvent>> {
  const held = await foldLog({ ...options, did, input: { chain: winner, events: [] } })
  const source = await foldLog({ ...options, did, input: { chain: other, events: [] } })
  if (!held.ok || !source.ok) return winner

  let chain = winner
  const kept = new Set(held.states.map(({ digest }) => digest))
  for (const [i, state] of source.states.entries()) {
    if (kept.has(state.digest) || state.digest === source.states[i - 1]?.digest) continue
    const entry = other[i]
    if (entry === undefined) continue
    const before = chain.findIndex(({ event }) => event.g > state.gen)
    if (before === -1) continue
    const candidate = [...chain.slice(0, before), entry, ...chain.slice(before)]
    const folded = await foldLog({ ...options, did, input: { chain: candidate, events: [] } })
    if (folded.ok && folded.head.digest === held.head.digest) {
      chain = candidate
      kept.add(state.digest)
    }
  }
  return chain
}

async function settledChain({
  did,
  a,
  b,
  ...options
}: SettledChainParams): Promise<Array<SignedEvent>> {
  const left = await foldLog({ ...options, did, input: { chain: a, events: [] } })
  const right = await foldLog({ ...options, did, input: { chain: b, events: [] } })
  if (left.ok && right.ok) {
    const through = left.states[left.states.length - 1]?.digest
    if (right.states.some((state) => state.digest === through)) {
      return await retainChainHistory({ ...options, did, a: b, b: a })
    }
  }
  const resolved = await resolveBranches({ ...options, did, chains: [a, b] })
  if (!resolved.ok) {
    throw new Error(`${resolved.failure === 'duplicity' ? LOG_FORKED : LOG_UNFOLDABLE}: ${did}`)
  }
  return await retainChainHistory({
    ...options,
    did,
    a: resolved.winner,
    b: resolved.winner === a ? b : a,
  })
}

export async function mergeLogs({
  did,
  left,
  right,
  ...options
}: MergeLogsParams): Promise<ControllerLog> {
  if (!isControllerLog(left) || !isControllerLog(right)) {
    throw new Error(`${MALFORMED_LOG}: ${did}`)
  }
  if (left.events.length > MAX_HELD_EVENTS || right.events.length > MAX_HELD_EVENTS) {
    throw new Error(`${LOG_TOO_LARGE}: ${did}`)
  }
  const a = snapshotLog(left)
  const b = snapshotLog(right)
  const chain = await settledChain({ ...options, did, a: a.chain, b: b.chain })
  const events: Array<SignedEvent<EpochEvent>> = []
  const kept = new Map<string, Array<Array<string>>>()
  for (const entry of [...a.events, ...b.events]) {
    if (!isEpochEventShape(entry)) continue
    const digest = digestOf(entry.event)
    const signatures = kept.get(digest)
    if (signatures?.some((sigs) => sameSignatures(sigs, entry.sigs))) continue
    if (signatures === undefined) {
      kept.set(digest, [entry.sigs])
    } else {
      signatures.push(entry.sigs)
    }
    events.push({ event: entry.event, sigs: [...entry.sigs] })
  }
  return { chain, events }
}

export type PruneLogParams = { did: string; input: ControllerLog } & ControllerFoldOptions

export async function pruneLog({ input, did, ...options }: PruneLogParams): Promise<ControllerLog> {
  const log = snapshotLog(input)
  const held = await foldHeld({ ...options, did, log, limits: undefined })
  if (!('result' in held)) {
    throw new Error(
      held.index === -1
        ? `${held.reason}: ${did}`
        : `${LOG_UNFOLDABLE}: ${did}: ${held.reason} at event ${held.index}`,
    )
  }
  const { states } = held.result
  const chain: Array<SignedEvent> = []
  for (const [i, signed] of log.chain.entries()) {
    const state = states[i]
    const prior = states[i - 1]
    if (i === 0 || (state !== undefined && state.digest !== prior?.digest)) {
      chain.push(signed)
    }
  }
  return { chain, events: appliedCopies(held) }
}
