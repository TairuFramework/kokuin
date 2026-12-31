import { documentDenied, signingKeysOf } from '@kokuin/token'

import { digestOf } from './canonical.js'
import { cloneData } from './clone-data.js'
import { type EpochEvent, isEpochEventShape, verifyEpochSignature } from './epoch-events.js'
import type { MemberEntry, SignedEvent } from './events.js'
import type { KeyState, MemberState } from './fold-log.js'
import {
  createDenialMatcher,
  createKeyTarget,
  type DenialMatcher,
  isRootKey,
  memberCarriesKey,
  namesRoot,
  type RootKeySet,
} from './fold-members.js'
import type { ControllerFoldOptions } from './fold-types.js'
import { MAX_EPOCH_EVENTS, MAX_FAILED_SIGNATURES } from './limits.js'
import { MALFORMED_LOG } from './log-shape.js'
import { snapshotEntries } from './log-snapshot.js'
import { hasOnlyWireFields } from './wire-fields.js'

type EvaluateParams = {
  candidate: Candidate
  causal: EpochState
  anchor: KeyState
  roots: RootKeySet
  matches: DenialMatcher
  target: (key: string) => string
  budget: SignatureBudget
} & ControllerFoldOptions

export const ADD_NOT_ROOT = 'only root may add a member'

export const ADD_KEY_IS_ROOT = 'member key is a root key'

export const ADD_DID_MISMATCH = 'member DID does not carry its key'

export const ADD_KEY_DENIED = 'member is denied in the causal state'

export const ADD_KEY_ALREADY_MEMBER = 'member key is already an effective member'

export const SELF_RENEW = 'a member may not renew itself'

export const SELF_REMOVE = 'a member may not remove itself'

export const UNKNOWN_MEMBER = 'target is not a member of the causal state'

export const MEMBER_REVOKES_MEMBER = 'a member may not revoke a member'

export const REVOKE_NAMES_ROOT_KEY = 'revoke targets a key the chain publishes'

export const TOO_MANY_FAILED_SIGNATURES =
  'controller log exceeds request limits: too many signatures fail to verify'

type EpochState = {
  added: Map<string, MemberEntry>
  removed: Set<string>
  leases: Map<string, number>
  deny: Set<string>
}

export type EpochLimits = { MAX_EPOCH_EVENTS: number }

export const DEFAULT_EPOCH_LIMITS: EpochLimits = { MAX_EPOCH_EVENTS }

export type FoldEpochParams = ControllerFoldOptions & {
  did: string
  chainStates: Array<KeyState>
  events: Array<unknown>
  trusted?: Array<unknown>
  limits?: Partial<EpochLimits>
}

export type FoldEpochResult = {
  ok: true
  head: KeyState
  applied: Array<string>
  pending: number
  rejected: number
}

export type FoldEpochDetail = FoldEpochResult & {
  reasons: Map<string, string>
  authentic: Map<string, SignedEvent<EpochEvent>>
}

export type FoldEpochRefusal = { ok: false; reason: string }

function emptyState(): EpochState {
  return { added: new Map(), removed: new Set(), leases: new Map(), deny: new Set() }
}

function copyState(state: EpochState): EpochState {
  return {
    added: new Map(state.added),
    removed: new Set(state.removed),
    leases: new Map(state.leases),
    deny: new Set(state.deny),
  }
}

function joinInto(into: EpochState, other: EpochState): void {
  for (const [add, entry] of other.added) into.added.set(add, entry)
  for (const add of other.removed) into.removed.add(add)
  for (const [add, lease] of other.leases) {
    const current = into.leases.get(add)
    if (current === undefined || lease > current) into.leases.set(add, lease)
  }
  for (const entry of other.deny) into.deny.add(entry)
}

function anchorState(anchor: KeyState): EpochState {
  const state = emptyState()
  for (const member of anchor.members.values()) {
    state.added.set(member.add, {
      did: member.did,
      key: member.key,
      add: member.add,
      lease: member.lease,
    })
    if (member.removed) state.removed.add(member.add)
  }
  for (const entry of anchor.deny) state.deny.add(entry)
  return state
}

function isDenied(deny: ReadonlySet<string>, member: MemberEntry): boolean {
  return documentDenied({ deny, did: member.did })
}

function isEffective(state: EpochState, member: MemberEntry): boolean {
  return !state.removed.has(member.add) && !isDenied(state.deny, member)
}

type Candidate = {
  digest: string
  event: EpochEvent
  copies: Array<SignedEvent<EpochEvent>>
  authentic?: SignedEvent<EpochEvent>
  trusted?: SignedEvent<EpochEvent>
}

type SignatureBudget = { failed: number }

function exhausted(budget: SignatureBudget): boolean {
  return budget.failed > MAX_FAILED_SIGNATURES
}

type IntrinsicRefusalParams = { event: EpochEvent; did: string; anchor: KeyState }

function intrinsicRefusal({ event, did, anchor }: IntrinsicRefusalParams): string | null {
  if (event.i !== did) return 'event names a different controller'
  if (event.g !== anchor.gen) return 'event names a different generation'
  return null
}

type CanonicalCopyParams = {
  copies: Array<SignedEvent<EpochEvent>>
  verifies: (copy: SignedEvent<EpochEvent>) => Promise<boolean>
  budget: SignatureBudget
}

async function canonicalCopy({
  copies,
  verifies,
  budget,
}: CanonicalCopyParams): Promise<SignedEvent<EpochEvent> | undefined> {
  const distinct = new Map<string, SignedEvent<EpochEvent>>()
  for (const copy of copies) {
    const key = JSON.stringify(copy.sigs)
    if (!distinct.has(key)) distinct.set(key, copy)
  }
  for (const key of [...distinct.keys()].sort()) {
    const copy = distinct.get(key) as SignedEvent<EpochEvent>
    if (await verifies(copy)) return copy
    budget.failed += copy.sigs.length
    if (exhausted(budget)) return undefined
  }
  return undefined
}

async function evaluate({
  candidate,
  causal,
  anchor,
  roots,
  matches,
  budget,
  target,
  ...options
}: EvaluateParams): Promise<{ reason: string } | { effect: EpochState }> {
  const { event, digest } = candidate
  const authenticate = async (verifies: (copy: SignedEvent<EpochEvent>) => Promise<boolean>) => {
    return (
      candidate.trusted ?? (await canonicalCopy({ copies: candidate.copies, verifies, budget }))
    )
  }
  let signer: MemberEntry | null = null
  if (event.by === undefined) {
    candidate.authentic = await authenticate(
      async (c) =>
        await verifyEpochSignature({ ...options, signed: c, signer: { rootKeys: anchor.keys } }),
    )
    if (candidate.authentic === undefined) {
      return { reason: 'invalid root signature' }
    }
  } else {
    const member = causal.added.get(event.by)
    if (member === undefined) return { reason: 'signer is not a member of the causal state' }
    if (causal.removed.has(event.by)) return { reason: 'signer was removed in the causal state' }
    if (isDenied(causal.deny, member)) return { reason: 'signer is denied in the causal state' }
    const [authorityKey] = signingKeysOf({ did: member.did, relationship: 'assertionMethod' }) ?? []
    if (authorityKey === undefined) return { reason: 'invalid member signature' }
    candidate.authentic = await authenticate(
      async (c) =>
        await verifyEpochSignature({
          ...options,
          signed: c,
          signer: { memberAuthorityKey: authorityKey },
        }),
    )
    if (candidate.authentic === undefined) {
      return { reason: 'invalid member signature' }
    }
    signer = member
  }

  const effect = emptyState()
  switch (event.t) {
    case 'rev': {
      if (signer !== null) {
        for (const member of causal.added.values()) {
          if (matches(event.x, member)) {
            return { reason: MEMBER_REVOKES_MEMBER }
          }
        }
      }
      if (namesRoot({ target: event.x, state: anchor, keyTarget: target })) {
        return { reason: REVOKE_NAMES_ROOT_KEY }
      }
      effect.deny.add(event.x)
      return { effect }
    }
    case 'add': {
      if (signer !== null) return { reason: ADD_NOT_ROOT }
      const entry: MemberEntry = { did: event.did, key: event.key, add: digest, lease: event.lease }
      if (!memberCarriesKey(entry.did, entry.key)) return { reason: ADD_DID_MISMATCH }
      if (isRootKey(entry.key, roots)) return { reason: ADD_KEY_IS_ROOT }
      if (isDenied(causal.deny, entry)) return { reason: ADD_KEY_DENIED }
      for (const member of causal.added.values()) {
        if (member.key === entry.key && isEffective(causal, member)) {
          return { reason: ADD_KEY_ALREADY_MEMBER }
        }
      }
      effect.added.set(digest, entry)
      return { effect }
    }
    case 'ren':
    case 'rmv': {
      const target = causal.added.get(event.add)
      if (target === undefined) return { reason: UNKNOWN_MEMBER }
      if (signer !== null && signer.key === target.key) {
        return { reason: event.t === 'ren' ? SELF_RENEW : SELF_REMOVE }
      }
      if (event.t === 'ren') effect.leases.set(event.add, event.lease)
      else effect.removed.add(event.add)
      return { effect }
    }
    default:
      return { reason: 'unknown epoch event type' }
  }
}

function insertSorted(sorted: Array<string>, digest: string): void {
  let lo = 0
  let hi = sorted.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if ((sorted[mid] as string) < digest) lo = mid + 1
    else hi = mid
  }
  sorted.splice(lo, 0, digest)
}

type FoldEpochWithTargetParams = {
  params: FoldEpochParams
  target: (key: string) => string
}

export async function foldEpochDetailed(
  params: FoldEpochParams,
): Promise<FoldEpochDetail | FoldEpochRefusal> {
  return foldEpochWithTarget({ params, target: createKeyTarget() })
}

export async function foldEpochWithTarget({
  params,
  target,
}: FoldEpochWithTargetParams): Promise<FoldEpochDetail | FoldEpochRefusal> {
  if (
    !params.events.every(hasOnlyWireFields) ||
    (params.trusted !== undefined && !params.trusted.every(hasOnlyWireFields))
  ) {
    return { ok: false, reason: MALFORMED_LOG }
  }
  if (params.foldScope != null) return params.foldScope.epoch(params)
  const { did } = params
  const chainStates = cloneData(params.chainStates)
  const events = snapshotEntries(params.events)
  const maxEvents = params.limits?.MAX_EPOCH_EVENTS ?? DEFAULT_EPOCH_LIMITS.MAX_EPOCH_EVENTS
  const anchor = chainStates[chainStates.length - 1] as KeyState
  const reasons = new Map<string, string>()
  let rejected = 0

  const chainDigests = new Set(chainStates.map((state) => state.digest))

  const rootKeys = new Set<string>()
  const commitments = new Set<string>()
  for (const state of chainStates) {
    if (state.gen !== anchor.gen) continue
    for (const key of [...state.keys, ...state.agreement]) rootKeys.add(key)
    for (const commitment of state.next) commitments.add(commitment)
  }
  const roots: RootKeySet = { keys: rootKeys, commitments, recovery: anchor.recovery }
  const matches = createDenialMatcher()

  const candidates = new Map<string, Candidate>()
  const otherEpochs = new Set<string>()
  const counted = new Set<string>()
  for (const entry of snapshotEntries(params.trusted ?? [])) {
    if (!isEpochEventShape(entry) || entry.event.e !== anchor.epoch) continue
    if (intrinsicRefusal({ event: entry.event, did, anchor }) !== null) continue
    const digest = digestOf(entry.event)
    if (!candidates.has(digest)) {
      candidates.set(digest, { digest, event: entry.event, copies: [entry], trusted: entry })
    }
  }
  for (const entry of events) {
    if (!isEpochEventShape(entry)) {
      rejected++
      continue
    }
    const digest = digestOf(entry.event)
    if (entry.event.e !== anchor.epoch) {
      otherEpochs.add(digest)
      continue
    }
    const refusal = intrinsicRefusal({ event: entry.event, did, anchor })
    if (refusal !== null) {
      reasons.set(digest, refusal)
      if (!counted.has(digest)) {
        counted.add(digest)
        rejected++
      }
      continue
    }
    const existing = candidates.get(digest)
    if (existing === undefined) {
      candidates.set(digest, { digest, event: entry.event, copies: [entry] })
    } else if (existing.trusted === undefined) {
      existing.copies.push(entry)
    }
  }

  const crossEpoch: Array<string> = []
  for (const candidate of candidates.values()) {
    if (
      candidate.event.p.some((parent) => {
        return (
          parent !== anchor.epoch &&
          !candidates.has(parent) &&
          (otherEpochs.has(parent) || chainDigests.has(parent))
        )
      })
    ) {
      crossEpoch.push(candidate.digest)
    }
  }
  for (const digest of crossEpoch) {
    candidates.delete(digest)
    reasons.set(digest, 'event lists a parent outside its epoch')
    rejected++
  }
  const children = new Map<string, Array<string>>()
  const waiting = new Map<string, number>()
  const ready: Array<string> = []
  for (const candidate of candidates.values()) {
    let waits = 0
    for (const parent of candidate.event.p) {
      if (parent === anchor.epoch) continue
      waits++
      if (candidates.has(parent)) {
        const list = children.get(parent)
        if (list === undefined) children.set(parent, [candidate.digest])
        else list.push(candidate.digest)
      }
    }
    waiting.set(candidate.digest, waits)
    if (waits === 0) insertSorted(ready, candidate.digest)
  }

  const anchorAfter = anchorState(anchor)
  const after = new Map<string, EpochState>()
  const unread = new Map<string, number>()
  const applied: Array<string> = []
  const authentic = new Map<string, SignedEvent<EpochEvent>>()
  const union = copyState(anchorAfter)
  const budget: SignatureBudget = { failed: 0 }
  let evaluated = 0

  while (ready.length > 0) {
    const digest = ready.shift() as string
    const candidate = candidates.get(digest) as Candidate
    evaluated++

    const causal = emptyState()
    let seenAnchor = false
    for (const parent of candidate.event.p) {
      if (parent === anchor.epoch) {
        if (!seenAnchor) joinInto(causal, anchorAfter)
        seenAnchor = true
        continue
      }
      const parentAfter = after.get(parent)
      if (parentAfter !== undefined) joinInto(causal, parentAfter)
      const left = (unread.get(parent) ?? 1) - 1
      if (left <= 0) {
        unread.delete(parent)
        after.delete(parent)
      } else {
        unread.set(parent, left)
      }
    }

    const outcome = await evaluate({
      ...params,
      candidate,
      causal,
      anchor,
      roots,
      matches,
      target,
      budget,
    })
    if (exhausted(budget)) {
      return { ok: false, reason: TOO_MANY_FAILED_SIGNATURES }
    }
    if ('reason' in outcome) {
      rejected++
      reasons.set(digest, outcome.reason)
      continue
    }
    applied.push(digest)
    if (candidate.authentic !== undefined) authentic.set(digest, candidate.authentic)
    joinInto(union, outcome.effect)
    const kids = children.get(digest)
    if (kids !== undefined && kids.length > 0) {
      joinInto(causal, outcome.effect)
      after.set(digest, causal)
      unread.set(digest, kids.length)
      for (const kid of kids) {
        const left = waiting.get(kid) as number
        waiting.set(kid, left - 1)
        if (left === 1) insertSorted(ready, kid)
      }
    }
  }

  const pending = candidates.size - evaluated
  const appliedSet = new Set(applied)
  for (const digest of candidates.keys()) {
    if (!appliedSet.has(digest) && !reasons.has(digest)) {
      reasons.set(digest, 'a parent is missing or was not applied')
    }
  }

  const members = new Map<string, MemberState>()
  for (const [add, entry] of union.added) {
    const lease = Math.max(entry.lease, union.leases.get(add) ?? 0)
    const removed = union.removed.has(add)
    const effective = !removed && !isDenied(union.deny, entry)
    members.set(add, { ...entry, lease, removed, effective })
  }
  return {
    ok: true,
    head: {
      ...anchor,
      deny: union.deny,
      members,
      saturated: applied.length > maxEvents,
    },
    applied,
    pending,
    rejected,
    reasons,
    authentic,
  }
}

export async function foldEpoch(
  params: FoldEpochParams,
): Promise<FoldEpochResult | FoldEpochRefusal> {
  return foldEpochResultWithTarget({ params, target: createKeyTarget() })
}

export async function foldEpochResultWithTarget({
  params,
  target,
}: FoldEpochWithTargetParams): Promise<FoldEpochResult | FoldEpochRefusal> {
  const detail = await foldEpochWithTarget({ params, target })
  if (!detail.ok) return detail
  const { reasons: _reasons, authentic: _authentic, ...result } = detail
  return result
}
