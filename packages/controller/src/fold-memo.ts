import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'

import { digestOf } from './canonical.js'
import type { EpochLimits } from './epoch.js'
import {
  type AuthoritativeLog,
  type AuthoritativeLogParams,
  authoritativeLogWithin,
} from './history.js'
import { type ControllerLog, isControllerLog } from './log.js'
import { snapshotLog } from './log-snapshot.js'

/** How many settled folds {@link memoizedAuthoritativeLog} keeps, least recently used evicted first. */
export const FOLD_MEMO_SIZE = 256

/**
 * A remembered fold: its answer, and whether it was "nothing new" — `log` was the `seen` it was handed.
 * That second half cannot be kept as the object: the `seen` of a later hit is a different object with
 * the same content, and it is that object `LogStore.merge` must get back to skip its write.
 */
type MemoEntry = { log: ControllerLog; unchanged: boolean; result: AuthoritativeLog['result'] }

// Share pure folds across resolver instances. The key includes every input.
const memo = new Map<string, MemoEntry>()
const providerIDs = new WeakMap<CryptoProvider, number>()
let nextProviderID = 0

function providerID(crypto: CryptoProvider): number {
  let id = providerIDs.get(crypto)
  if (id === undefined) {
    id = nextProviderID++
    providerIDs.set(crypto, id)
  }
  return id
}

/** Whether a log entry is shaped like a signed event and carries no capability authorisation. */
function memoizableEntry(entry: unknown): boolean {
  if (entry == null || typeof entry !== 'object') return false
  const { event } = entry as { event?: unknown }
  if (event == null || typeof event !== 'object') return false
  // A capability-authorised event is verified against the clock: its fold is a function of the time
  // as well as of the log, so the same bytes may not fold the same way twice. This version of the
  // fold has no such event, but a log carrying a `cap` must never be answered from memory.
  return !Object.hasOwn(event, 'cap')
}

function memoizableLog(log: unknown): log is ControllerLog {
  return (
    isControllerLog(log) && log.chain.every(memoizableEntry) && log.events.every(memoizableEntry)
  )
}

/** {@link memoizedAuthoritativeLog}'s input: the fold's, and the loaded log's digest when known. */
export type MemoizedAuthoritativeLogParams = AuthoritativeLogParams & {
  /** `digestOf(loaded)`, supplied by a caller that holds it; see `DigestedControllerLog`. */
  loadedDigest?: string
}

type MemoKeyParams = {
  params: AuthoritativeLogParams
  loadedDigest: string | undefined
  limits: object | undefined
}

/**
 * The memo key: every input of the fold, or undefined when the inputs are not memoizable.
 *
 * `authoritativeLogWithin` reads nothing but its arguments — no clock, no callback, no store — so its
 * answer is a function of the DID, the exact loaded log, the exact seen log and the epoch limits. The
 * logs are keyed by canonical digest: any new event (a revoke) changes the digest and forces a fold,
 * and so does any difference in what was seen. Only the default limits are memoized; lowered limits
 * are a test-only path.
 */
function memoKey({ params, loadedDigest, limits }: MemoKeyParams): string | undefined {
  const { did, loaded, seen, crypto } = params
  if (limits !== undefined) return undefined
  if (!memoizableLog(loaded)) return undefined
  if (seen !== undefined && !memoizableLog(seen)) return undefined
  try {
    return JSON.stringify([
      providerID(crypto ?? nobleCrypto),
      did,
      loadedDigest ?? digestOf(loaded),
      seen === undefined ? null : digestOf(seen),
    ])
  } catch {
    // Not canonicalizable (non-finite number, too deep): the fold refuses it, and nothing is kept.
    return undefined
  }
}

/**
 * {@link authoritativeLogWithin}, answered from a bounded, process-wide memo when the exact same
 * inputs were folded before. The fold verifies every signature of the log, every time; on a phone
 * syncing documents from one controller that is most of the CPU, for a log that has not changed.
 *
 * Only successes are remembered: a refusal (truncation, fork, a malformed log) is recomputed on every
 * call, and so throws again. The anti-truncation check is not bypassed because `seen` is part of the
 * key: a prefix memoized before anything was seen is a different entry from the same prefix
 * presented against the longer log accepted since, and that one is folded — and refused.
 *
 * With a `loadedDigest` the key is not hashed but taken on trust, and looked up on the caller's log
 * as handed over: a hit neither hashes nor copies it. Only a miss snapshots the log, checks the
 * digest against the copy, and folds it; a digest naming another log throws rather than being kept.
 */
export async function memoizedAuthoritativeLog(
  { loadedDigest, ...input }: MemoizedAuthoritativeLogParams,
  limits?: Partial<EpochLimits>,
): Promise<AuthoritativeLog> {
  // Without a digest the key is hashed over the owned copy, so the log keyed is the log folded.
  const owned =
    loadedDigest === undefined ? { ...input, loaded: snapshotLog(input.loaded) } : undefined
  const key = memoKey({ params: owned ?? input, loadedDigest, limits })
  const known = key === undefined ? undefined : memo.get(key)
  if (key !== undefined && known !== undefined) {
    // Refreshed, so the least recently *used* entry is the one evicted.
    memo.delete(key)
    memo.set(key, known)
    const { seen } = input
    return { log: known.unchanged && seen !== undefined ? seen : known.log, result: known.result }
  }
  const params = owned ?? { ...input, loaded: snapshotLog(input.loaded) }
  // Checked once per miss, so a broken trust contract fails loud instead of keying another log's fold.
  if (key !== undefined && loadedDigest !== undefined && digestOf(params.loaded) !== loadedDigest) {
    throw new Error(
      `${params.context}: supplied log digest does not match the log for ${params.did}; ` +
        'a DigestedControllerLog must carry digestOf(log) over that exact log',
    )
  }
  const settled = await authoritativeLogWithin(params, limits)
  if (key === undefined) {
    return settled
  }
  memo.set(key, {
    log: settled.log,
    unchanged: settled.log === params.seen,
    result: settled.result,
  })
  if (memo.size > FOLD_MEMO_SIZE) {
    const oldest = memo.keys().next().value
    if (oldest !== undefined) memo.delete(oldest)
  }
  return settled
}

/** Forget every memoized fold. Test-only; not exported from the package. */
export function clearFoldMemo(): void {
  memo.clear()
}
