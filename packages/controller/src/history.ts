import { digestOf, isCanonicalizable } from './canonical.js'
import type { EpochLimits } from './epoch.js'
import { ControllerErrors } from './error-registry.js'
import type { SignedEvent } from './events.js'
import { type FoldResult, foldLog, type KeyState } from './fold.js'
import { foldError } from './fold-error.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import { MAX_LOG_EVENTS } from './limits.js'
import {
  appliedCopies,
  type ControllerLog,
  isControllerLog,
  LOG_FORKED,
  LOG_NOT_AUTHORITATIVE,
  LOG_TOO_LARGE,
  MALFORMED_LOG,
  retainChainHistory,
  withEpoch,
} from './log.js'
import { snapshotLog } from './log-snapshot.js'
import { resolveBranches } from './supersede.js'

type RecallParams = {
  did: string
  seen: ControllerLog | undefined
  options?: ControllerFoldOptions
}

type AuthoritativeLogWithinParams = {
  params: AuthoritativeLogParams
  limits?: Partial<EpochLimits>
}

export { LOG_FORKED, LOG_NOT_AUTHORITATIVE }

export type LogStore = {
  get(did: string): Promise<ControllerLog | undefined>
  merge(params: LogStoreMergeParams): Promise<ControllerLog>
}

export function createMemoryLogStore(): LogStore {
  const logs = new Map<string, ControllerLog>()
  const tails = new Map<string, Promise<void>>()
  return {
    async get(did: string): Promise<ControllerLog | undefined> {
      const log = logs.get(did)
      return isControllerLog(log) ? log : undefined
    },
    merge({ did, update }): Promise<ControllerLog> {
      const previous = tails.get(did) ?? Promise.resolve()
      const run = previous.then(async () => {
        const stored = logs.get(did)
        const current = isControllerLog(stored) ? stored : undefined
        const next = await update(current)
        if (!isControllerLog(next)) throw new Error(MALFORMED_LOG)
        if (next !== current) logs.set(did, next)
        return next
      })
      const tail = run.then(
        () => undefined,
        () => undefined,
      )
      tails.set(did, tail)
      void tail.then(() => {
        if (tails.get(did) === tail) {
          tails.delete(did)
        }
      })
      return run
    },
  }
}

async function recall({
  did,
  seen,
  options = {},
}: RecallParams): Promise<{ log: ControllerLog; head: KeyState } | undefined> {
  if (seen == null || !isControllerLog(seen) || seen.chain.length === 0) {
    return undefined
  }
  const folded = await foldLog({ ...options, did, input: { chain: seen.chain, events: [] } })
  const head = folded.ok ? folded.states[folded.states.length - 1] : undefined
  return head === undefined ? undefined : { log: seen, head }
}

type Entry = Pick<SignedEvent, 'sigs' | 'recoveryKey'> & { event: unknown }

function sameEntry(entry: Entry, other: unknown): boolean {
  if (other == null || typeof other !== 'object') return false
  const { event, sigs, recoveryKey } = other as Partial<SignedEvent>
  if (recoveryKey !== entry.recoveryKey || !Array.isArray(sigs)) return false
  if (sigs.length !== entry.sigs.length || sigs.some((sig, i) => sig !== entry.sigs[i])) {
    return false
  }
  return isCanonicalizable({ value: event }) && digestOf(event) === digestOf(entry.event)
}

function sameLog(next: ControllerLog, seen: ControllerLog): boolean {
  const pairs: Array<[Array<Entry>, Array<unknown>]> = [
    [next.chain, seen.chain],
    [next.events, seen.events],
  ]
  return pairs.every(([mine, theirs]) => {
    return mine.length === theirs.length && mine.every((entry, i) => sameEntry(entry, theirs[i]))
  })
}

export type AuthoritativeLogParams = ControllerFoldOptions & {
  did: string
  loaded: ControllerLog
  seen: ControllerLog | undefined
  context: string
}

export type AuthoritativeLog = { log: ControllerLog; result: Extract<FoldResult, { ok: true }> }

export async function authoritativeLog(params: AuthoritativeLogParams): Promise<AuthoritativeLog> {
  return await authoritativeLogWithin({ params })
}

export async function authoritativeLogWithin({
  params: { did, loaded, seen, context, crypto, foldScope },
  limits,
}: AuthoritativeLogWithinParams): Promise<AuthoritativeLog> {
  const invalid = (reason: string, index: number) => {
    return foldError(reason, `${context}: invalid log for ${did}: ${reason} at event ${index}`)
  }
  if (!isControllerLog(loaded)) {
    throw invalid(MALFORMED_LOG, 0)
  }
  if (loaded.events.length > MAX_LOG_EVENTS) {
    throw invalid(LOG_TOO_LARGE, -1)
  }
  const originalSeen = seen
  loaded = snapshotLog(loaded)
  seen = seen === undefined ? undefined : snapshotLog(seen)
  const loadedChain = await foldLog({
    did,
    input: { chain: loaded.chain, events: [] },
    crypto,
    foldScope,
  })
  if (!loadedChain.ok) {
    throw invalid(loadedChain.reason, loadedChain.index)
  }
  const loadedHead = loadedChain.states[loadedChain.states.length - 1]
  if (loadedHead === undefined) {
    throw invalid('no state produced', 0)
  }

  let chain = loaded.chain
  let states = loadedChain.states
  const memory = await recall({ did, seen, options: { crypto, foldScope } })
  if (memory !== undefined && !states.some((state) => state.digest === memory.head.digest)) {
    const resolved = await resolveBranches({
      did,
      chains: [memory.log.chain, loaded.chain],
      crypto,
      foldScope,
    })
    if (!resolved.ok) {
      if (resolved.failure === 'duplicity')
        throw ControllerErrors.create('CONTROLLER_LOG_FORKED', { message: `${LOG_FORKED}: ${did}` })
      throw ControllerErrors.create('CONTROLLER_LOG_NOT_AUTHORITATIVE', {
        message: `${LOG_NOT_AUTHORITATIVE}: ${did}`,
      })
    }
    const winner = await foldLog({
      did,
      input: { chain: resolved.winner, events: [] },
      crypto,
      foldScope,
    })
    const winnerHead = winner.ok ? winner.states[winner.states.length - 1] : undefined
    if (!winner.ok || winnerHead === undefined || winnerHead.digest !== loadedHead.digest) {
      throw ControllerErrors.create('CONTROLLER_LOG_NOT_AUTHORITATIVE', {
        message: `${LOG_NOT_AUTHORITATIVE}: ${did}`,
      })
    }
    chain = resolved.winner
    states = winner.states
  }

  if (memory !== undefined) {
    chain = await retainChainHistory({ did, a: chain, b: memory.log.chain, crypto, foldScope })
    if (chain !== loaded.chain) {
      const retained = await foldLog({ did, input: { chain, events: [] }, crypto, foldScope })
      if (!retained.ok) throw invalid(retained.reason, retained.index)
      states = retained.states
    }
  }

  const held = await withEpoch({
    did,
    states,
    events: loaded.events,
    limits,
    trusted: memory?.log.events,
    crypto,
    foldScope,
  })
  if (!('result' in held)) {
    throw invalid(held.reason, held.index)
  }
  const log = { chain, events: appliedCopies(held, limits) }
  return {
    log:
      memory !== undefined &&
      sameLog(log, memory.log) &&
      originalSeen !== undefined &&
      isControllerLog(originalSeen) &&
      sameLog(log, originalSeen)
        ? originalSeen
        : log,
    result: held.result,
  }
}

export type LogStoreMergeParams = {
  did: string
  update: (current: ControllerLog | undefined) => Promise<ControllerLog>
}
