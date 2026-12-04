import { compareRecordDecisionHLC, parseCanonicalHLC } from './clock.js'
import type { VerifiedRecordOp } from './op.js'
import type { RecordClaim } from './record.js'

type CompareMonotonicParams = {
  incoming: VerifiedRecordOp
  stored: VerifiedRecordOp
  policy: Extract<MergePolicy, { kind: 'monotonic' }>
  onEqual: ((params: CompareRecordOpsParamsOnEqualParams) => EqualVersionDecision) | undefined
}
export type CompareRecordOpsParams = {
  incoming: VerifiedRecordOp
  stored: VerifiedRecordOp | null
  policy: MergePolicy
  onEqual?: (params: CompareRecordOpsParamsOnEqualParams) => EqualVersionDecision
}

export type MergePolicy =
  | { kind: 'lww' }
  | {
      kind: 'monotonic'
      version: (claim: RecordClaim) => ReadonlyArray<number>
      versionOrder?: 'hlc'
    }
  | { kind: 'immutable' }

export type EqualVersionDecision = 'resolve' | 'fork'

export type MergeDecision = {
  status: 'apply' | 'noop' | 'reject' | 'fork'
  reason?: string
  conflict?: { storedOpHash: string; incomingOpHash: string }
}

function compareStrings(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

function byContentDigest(incoming: VerifiedRecordOp, stored: VerifiedRecordOp): 'apply' | 'noop' {
  return compareStrings(incoming.contentDigest, stored.contentDigest) > 0 ? 'apply' : 'noop'
}

function compareLWW(incoming: VerifiedRecordOp, stored: VerifiedRecordOp): MergeDecision {
  const incomingStamp = parseCanonicalHLC(incoming.claim.hlc)
  if (incomingStamp === null) {
    return { status: 'reject', reason: 'hlc-not-canonical' }
  }
  const storedStamp = parseCanonicalHLC(stored.claim.hlc)
  if (storedStamp === null) {
    return { status: 'apply', reason: 'stored-hlc-not-canonical' }
  }
  const order = compareRecordDecisionHLC(incoming.claim.hlc, stored.claim.hlc)
  if (order !== 0) {
    return { status: order > 0 ? 'apply' : 'noop' }
  }
  return { status: byContentDigest(incoming, stored) }
}

export function readVersion(
  version: (claim: RecordClaim) => ReadonlyArray<number>,
  claim: RecordClaim,
): ReadonlyArray<number> | null {
  let tuple: unknown
  try {
    tuple = version(claim)
  } catch {
    return null
  }
  if (!Array.isArray(tuple) || !tuple.every((part) => Number.isFinite(part))) {
    return null
  }
  return tuple as ReadonlyArray<number>
}

function readMonotonicVersion(
  policy: Extract<MergePolicy, { kind: 'monotonic' }>,
  claim: RecordClaim,
): ReadonlyArray<number> | null {
  const tuple = readVersion(policy.version, claim)
  if (
    tuple === null ||
    (policy.versionOrder === 'hlc' &&
      (typeof claim.meta.version !== 'string' || parseCanonicalHLC(claim.meta.version) === null))
  )
    return null
  return tuple
}

function compareTuples(left: ReadonlyArray<number>, right: ReadonlyArray<number>): number {
  const length = Math.min(left.length, right.length)
  for (let index = 0; index < length; index++) {
    const difference = (left[index] as number) - (right[index] as number)
    if (difference !== 0) {
      return difference
    }
  }
  return left.length - right.length
}

function compareMonotonic({
  incoming,
  stored,
  policy,
  onEqual,
}: CompareMonotonicParams): MergeDecision {
  const incomingVersion = readMonotonicVersion(policy, incoming.claim)
  if (incomingVersion === null) {
    return { status: 'reject', reason: 'version-invalid' }
  }
  const storedVersion = readMonotonicVersion(policy, stored.claim)
  if (storedVersion === null) {
    return { status: 'apply', reason: 'stored-version-invalid' }
  }
  const order =
    policy.versionOrder === 'hlc'
      ? compareRecordDecisionHLC(
          incoming.claim.meta.version as string,
          stored.claim.meta.version as string,
        )
      : compareTuples(incomingVersion, storedVersion)
  if (order !== 0) {
    return { status: order > 0 ? 'apply' : 'noop' }
  }
  const conflict = { storedOpHash: stored.opHash, incomingOpHash: incoming.opHash }
  if (onEqual?.({ incoming, stored }) === 'fork') {
    return { status: 'fork', reason: 'equal-version-fork', conflict }
  }
  return { status: byContentDigest(incoming, stored), reason: 'equal-version-conflict', conflict }
}

function compareImmutable(incoming: VerifiedRecordOp, stored: VerifiedRecordOp): MergeDecision {
  const conflict = { storedOpHash: stored.opHash, incomingOpHash: incoming.opHash }
  return { status: byContentDigest(incoming, stored), reason: 'immutable-conflict', conflict }
}

function admitFirstWrite(incoming: VerifiedRecordOp, policy: MergePolicy): MergeDecision {
  switch (policy.kind) {
    case 'lww':
      return parseCanonicalHLC(incoming.claim.hlc) === null
        ? { status: 'reject', reason: 'hlc-not-canonical' }
        : { status: 'apply' }
    case 'monotonic':
      return readMonotonicVersion(policy, incoming.claim) === null
        ? { status: 'reject', reason: 'version-invalid' }
        : { status: 'apply' }
    case 'immutable':
      return { status: 'apply' }
  }
}

export function compareRecordOps({
  incoming,
  stored,
  policy,
  onEqual,
}: CompareRecordOpsParams): MergeDecision {
  if (stored === null) {
    return admitFirstWrite(incoming, policy)
  }
  if (incoming.opHash === stored.opHash) {
    return { status: 'noop' }
  }
  switch (policy.kind) {
    case 'lww':
      return compareLWW(incoming, stored)
    case 'monotonic':
      return compareMonotonic({
        incoming,
        stored,
        policy,
        onEqual,
      })
    case 'immutable':
      return compareImmutable(incoming, stored)
  }
}

export type CompareRecordOpsParamsOnEqualParams = {
  incoming: VerifiedRecordOp
  stored: VerifiedRecordOp
}
