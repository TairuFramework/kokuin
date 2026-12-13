import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'

import { digestOf } from './canonical.js'
import type { EpochLimits } from './epoch.js'
import type { FoldResult } from './fold.js'
import {
  type AuthoritativeLog,
  type AuthoritativeLogParams,
  authoritativeLogWithin,
} from './history.js'
import { type ControllerLog, isControllerLog } from './log.js'
import { snapshotLog } from './log-snapshot.js'

type MemoizedAuthoritativeLogWithinParams = {
  params: MemoizedAuthoritativeLogParams
  limits?: Partial<EpochLimits>
}

export const FOLD_MEMO_SIZE = 256

type MemoEntry = {
  log: ControllerLog
  unchanged: boolean
  result: Extract<FoldResult, { ok: true }>
}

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

function memoizableEntry(entry: unknown): boolean {
  if (entry == null || typeof entry !== 'object') return false
  const { event } = entry as { event?: unknown }
  if (event == null || typeof event !== 'object') return false
  return !Object.hasOwn(event, 'cap')
}

function memoizableLog(log: unknown): log is ControllerLog {
  return (
    isControllerLog(log) && log.chain.every(memoizableEntry) && log.events.every(memoizableEntry)
  )
}

export type MemoizedAuthoritativeLogParams = AuthoritativeLogParams & {
  loadedDigest?: string
}

type MemoKeyParams = {
  params: AuthoritativeLogParams
  loadedDigest: string | undefined
  limits: object | undefined
}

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
    return undefined
  }
}

export async function memoizedAuthoritativeLog({
  params: { loadedDigest, ...input },
  limits,
}: MemoizedAuthoritativeLogWithinParams): Promise<AuthoritativeLog> {
  const owned =
    loadedDigest === undefined ? { ...input, loaded: snapshotLog(input.loaded) } : undefined
  const key =
    input.foldScope == null ? memoKey({ params: owned ?? input, loadedDigest, limits }) : undefined
  const known = key === undefined ? undefined : memo.get(key)
  if (key !== undefined && known !== undefined) {
    memo.delete(key)
    memo.set(key, known)
    const { seen } = input
    return { log: known.unchanged && seen !== undefined ? seen : known.log, result: known.result }
  }
  const params = owned ?? { ...input, loaded: snapshotLog(input.loaded) }
  if (
    (key !== undefined || input.foldScope != null) &&
    loadedDigest !== undefined &&
    digestOf(params.loaded) !== loadedDigest
  ) {
    throw new Error(
      `${params.context}: supplied log digest does not match the log for ${params.did}; ` +
        'a DigestedControllerLog must carry digestOf(log) over that exact log',
    )
  }
  const settled = await authoritativeLogWithin({ params, limits })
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

export function clearFoldMemo(): void {
  memo.clear()
}
