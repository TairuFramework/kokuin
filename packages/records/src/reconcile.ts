import { nobleCrypto } from '@kokuin/crypto'
import type { CryptoOptions } from '@kokuin/token'

import {
  assertListedLeaf,
  fingerprintRange,
  RANGE_LEAF_THRESHOLD,
  type RangeBounds,
  type RangeLeaf,
  type RangeLeafList,
  type RangeSummary,
  RecordRangeError,
  rangeContains,
  rangePosition,
} from './range.js'
import type { RecordKey } from './record.js'

export type AdvanceRecordPullParams = {
  state: RecordPullState
  local: ReadonlyArray<RangeLeaf>
  response: RangeResponse
} & CryptoOptions

export type RangeAnswer = 'matches' | 'differs' | 'empty'

export type RequesterStep = { answer: RangeAnswer; bounds: RangeBounds } | { get: Array<RecordKey> }

export type RecordPullState = {
  pending: Array<RangeBounds>
  requested: Array<RecordKey>
  complete: boolean
}

type RangeResponse = RangeSummary | RangeLeafList

function isLeafList(response: RangeResponse): response is RangeLeafList {
  return 'leaves' in response
}

function prefersResponder(listed: RangeLeaf, held: RangeLeaf | undefined): boolean {
  if (held === undefined) {
    return true
  }
  if (listed.order !== held.order) {
    return listed.order > held.order
  }
  if (listed.contentDigest !== held.contentDigest) return listed.contentDigest > held.contentDigest
  return listed.opHash !== held.opHash
}

async function answerFor(
  local: ReadonlyArray<RangeLeaf>,
  summary: RangeSummary,
  options?: CryptoOptions,
): Promise<RangeAnswer> {
  if (summary.count === 0) {
    return 'matches'
  }
  const expected = summary.fingerprint
  const mine = local.filter((leaf) => rangeContains({ bounds: summary.bounds, key: leaf }))
  if (mine.length === 0) {
    return 'empty'
  }
  return (await fingerprintRange({ ...options, leaves: mine })) === expected ? 'matches' : 'differs'
}

export type NextRequesterStepsParams = {
  local: ReadonlyArray<RangeLeaf>
  response: RangeResponse
} & CryptoOptions

export async function nextRequesterSteps({
  response,
  local,
  ...options
}: NextRequesterStepsParams): Promise<Array<RequesterStep>> {
  if (!isLeafList(response)) {
    const bounds = { ...response.bounds }
    return [{ answer: await answerFor(local, response, options), bounds }]
  }
  if (response.leaves.length > RANGE_LEAF_THRESHOLD) {
    throw new RecordRangeError({ message: 'Leaf list is longer than the leaf threshold' })
  }
  for (const listed of response.leaves) {
    assertListedLeaf(listed)
  }
  const held = new Map(
    local
      .filter((leaf) => rangeContains({ bounds: response.bounds, key: leaf }))
      .map((leaf) => [rangePosition(leaf), leaf] as const),
  )
  const seen = new Set<string>()
  const get: Array<RecordKey> = []
  for (const listed of response.leaves) {
    if (
      rangeContains({ bounds: response.bounds, key: listed }) &&
      !seen.has(rangePosition(listed)) &&
      prefersResponder(listed, held.get(rangePosition(listed)))
    ) {
      seen.add(rangePosition(listed))
      get.push({ type: listed.type, owner: listed.owner, id: listed.id })
    }
  }
  return get.length === 0 ? [] : [{ get }]
}

export function beginRecordPull(types: ReadonlyArray<string>): RecordPullState {
  const pending = [...new Set(types)].sort().map((type) => ({ type, lower: null, upper: null }))
  return { pending, requested: [], complete: pending.length === 0 }
}

function pendingIndexFor(pending: ReadonlyArray<RangeBounds>, bounds: RangeBounds): number {
  const index = pending.findIndex(
    (range) => range.type === bounds.type && range.lower === bounds.lower,
  )
  if (index === -1) {
    throw new RecordRangeError({ message: 'Response for a range the pass is not waiting on' })
  }
  const range = pending[index] as RangeBounds
  const { lower, upper } = bounds
  const endsInside = range.upper === null ? true : upper !== null && upper <= range.upper
  if (!endsInside || (lower !== null && upper !== null && upper <= lower)) {
    throw new RecordRangeError({
      message: 'Response reaches outside the range the pass is waiting on',
    })
  }
  return index
}

export async function advanceRecordPull({
  state,
  local,
  response,
  ...options
}: AdvanceRecordPullParams): Promise<{ state: RecordPullState; steps: Array<RequesterStep> }> {
  const index = pendingIndexFor(state.pending, response.bounds)
  const range = state.pending[index] as RangeBounds
  const pending = state.pending.map((bounds) => ({ ...bounds }))
  if (response.bounds.upper === range.upper) {
    pending.splice(index, 1)
  } else {
    pending[index] = { type: range.type, lower: response.bounds.upper, upper: range.upper }
  }

  let requested = state.requested.map((key) => ({ ...key }))
  const steps = await nextRequesterSteps({
    local,
    response,
    crypto: options.crypto ?? nobleCrypto,
  })
  for (const step of steps) {
    if ('answer' in step) {
      if (step.answer === 'differs') {
        pending.push(step.bounds)
      }
      continue
    }
    requested = [...requested, ...step.get]
  }
  return { state: { pending, requested, complete: pending.length === 0 }, steps }
}
