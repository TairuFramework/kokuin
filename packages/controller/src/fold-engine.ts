import { type CryptoProvider, nobleCrypto, type VerifyItem } from '@kokuin/crypto'
import {
  type CryptoOptions,
  normalizeDID,
  type ResolvedSigningKey,
  signingKeysOf,
} from '@kokuin/token'
import { base64urlnopad } from '@scure/base'
import { equalBytes } from '@sozai/bytes'

import { digestOf, isCanonicalizable } from './canonical.js'
import { cloneData } from './clone-data.js'
import { type EpochEvent, isEpochEventShape, verifyEpochSignature } from './epoch-events.js'
import {
  type InceptionEvent,
  isKeyList,
  isKeyTarget,
  isMemberEntry,
  keyTarget,
  type MemberEntry,
  type RotateEvent,
  type SignedEvent,
  type StateSnapshot,
  verifyInception,
  verifyReset,
  verifyRotate,
} from './events.js'
import { tryDecodeKeyIn } from './keys.js'
import { MAX_EPOCH_EVENTS, MAX_FAILED_SIGNATURES, MAX_LOG_EVENTS } from './limits.js'
import { type ControllerLog, isControllerLog, LOG_TOO_LARGE, MALFORMED_LOG } from './log.js'
import { snapshotEntries, snapshotLog } from './log-snapshot.js'
import { MEMBER_PIN_ALGORITHMS } from './policy.js'
import { hasOnlyWireFields } from './wire-fields.js'

export const ROTATE_NEEDS_SNAPSHOT = 'rotate carries no state snapshot'

export const SNAPSHOT_MALFORMED = 'malformed state snapshot'

export const SNAPSHOT_MEMBER_KEY_IS_ROOT = 'snapshot member key is a root key'

export const SNAPSHOT_MEMBER_DID_MISMATCH = 'snapshot member DID does not carry its key'

export const SNAPSHOT_DROPS_RETIRED_KEY = 'snapshot drops a retired key denial'

export function memberCarriesKey(did: string, key: string): boolean {
  if (!did.startsWith('did:peer:4')) return false
  let keys: Array<ResolvedSigningKey> | null
  try {
    keys = signingKeysOf(did)
  } catch {
    return false
  }
  if (keys == null || keys.length !== 1) {
    return false
  }
  const pinned = tryDecodeKeyIn({ value: key, signing: MEMBER_PIN_ALGORITHMS, agreement: [] })
  const [carried] = keys
  return (
    carried != null &&
    pinned != null &&
    carried.alg === pinned.alg &&
    MEMBER_PIN_ALGORITHMS.includes(carried.alg) &&
    equalBytes(carried.publicKey, pinned.publicKey)
  )
}

function canonicalDID(did: string): string {
  try {
    return normalizeDID(did)
  } catch {
    return did
  }
}

export function denialTargetsMember(entry: string, member: MemberEntry): boolean {
  return targets({ entry, member, canonical: canonicalDID, target: keyTarget })
}

function targets({
  entry,
  member,
  canonical,
  target,
}: {
  entry: string
  member: MemberEntry
  canonical: (did: string) => string
  target: (key: string) => string
}): boolean {
  if (entry === target(member.key)) {
    return true
  }
  return entry.startsWith('did:') && canonical(entry) === canonical(member.did)
}

export type DenialMatcher = (entry: string, member: MemberEntry) => boolean

type CreateDenialMatcherWithTargetParams = { target: (key: string) => string }

export function createDenialMatcher(): DenialMatcher {
  return createDenialMatcherWithTarget({ target: createKeyTarget() })
}

function createDenialMatcherWithTarget({
  target,
}: CreateDenialMatcherWithTargetParams): DenialMatcher {
  const canonical = new Map<string, string>()
  const canonicalOnce = (did: string): string => {
    let value = canonical.get(did)
    if (value === undefined) {
      value = canonicalDID(did)
      canonical.set(did, value)
    }
    return value
  }
  return (entry, member) => targets({ entry, member, canonical: canonicalOnce, target })
}

export function createKeyTarget(): (key: string) => string {
  const targets = new Map<string, string>()
  return (key) => {
    let value = targets.get(key)
    if (value === undefined) {
      value = keyTarget(key)
      targets.set(key, value)
    }
    return value
  }
}

function namesRoot({
  target,
  state,
  keyTarget,
}: {
  target: string
  state: KeyState
  keyTarget: (key: string) => string
}): boolean {
  return (
    state.keys.some((key) => keyTarget(key) === target) ||
    state.agreement.some((key) => keyTarget(key) === target) ||
    state.next.some((digest) => '#' + digest === target) ||
    '#' + state.recovery === target
  )
}

export type RootKeySet = {
  keys: ReadonlySet<string>
  commitments: ReadonlySet<string>
  recovery: string
}

export function isRootKey(key: string, root: RootKeySet): boolean {
  if (root.keys.has(key)) {
    return true
  }
  const digest = digestOf(key)
  return root.commitments.has(digest) || digest === root.recovery
}

export type ValidateSnapshotParams = {
  snapshot: StateSnapshot
  generationKeys: Array<string>
  generationCommitments: Array<string>
  recovery: string
  tombstones: ReadonlySet<string>
}

export function validateSnapshot(params: ValidateSnapshotParams): string | null {
  const { snapshot, generationKeys, generationCommitments, recovery, tombstones } = params
  const members: unknown = snapshot.members
  const removed: unknown = snapshot.removed === undefined ? [] : snapshot.removed
  const deny: unknown = snapshot.deny
  if (!Array.isArray(members) || !Array.isArray(removed) || !isKeyList(deny)) {
    return SNAPSHOT_MALFORMED
  }
  if (deny.some((target) => target.startsWith('#') && !isKeyTarget(target)))
    return SNAPSHOT_MALFORMED
  const adds = new Set<string>()
  const pins = new Set<string>()
  for (const entry of members) {
    if (
      !isMemberEntry(entry) ||
      tryDecodeKeyIn({ value: entry.key, signing: MEMBER_PIN_ALGORITHMS, agreement: [] }) == null
    ) {
      return SNAPSHOT_MALFORMED
    }
    if (adds.has(entry.add) || pins.has(entry.key)) {
      return SNAPSHOT_MALFORMED
    }
    adds.add(entry.add)
    pins.add(entry.key)
  }
  for (const entry of removed) {
    if (
      !isMemberEntry(entry) ||
      tryDecodeKeyIn({ value: entry.key, signing: MEMBER_PIN_ALGORITHMS, agreement: [] }) == null ||
      adds.has(entry.add)
    ) {
      return SNAPSHOT_MALFORMED
    }
    adds.add(entry.add)
  }
  const entries = [...members, ...removed] as Array<MemberEntry>
  const root: RootKeySet = {
    keys: new Set(generationKeys),
    commitments: new Set(generationCommitments),
    recovery,
  }
  for (const entry of entries) {
    if (isRootKey(entry.key, root)) {
      return SNAPSHOT_MEMBER_KEY_IS_ROOT
    }
  }
  for (const entry of entries) {
    if (!memberCarriesKey(entry.did, entry.key)) {
      return SNAPSHOT_MEMBER_DID_MISMATCH
    }
  }
  const denied = new Set(deny)
  for (const tombstone of tombstones) {
    if (!denied.has(tombstone)) {
      return SNAPSHOT_DROPS_RETIRED_KEY
    }
  }
  return null
}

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

function isDenied(deny: ReadonlySet<string>, member: MemberEntry, matches: DenialMatcher): boolean {
  for (const entry of deny) {
    if (matches(entry, member)) return true
  }
  return false
}

function isEffective(state: EpochState, member: MemberEntry, matches: DenialMatcher): boolean {
  return !state.removed.has(member.add) && !isDenied(state.deny, member, matches)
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

function intrinsicRefusal(event: EpochEvent, did: string, anchor: KeyState): string | null {
  if (event.i !== did) return 'event names a different controller'
  if (event.g !== anchor.gen) return 'event names a different generation'
  return null
}

async function canonicalCopy(
  copies: Array<SignedEvent<EpochEvent>>,
  verifies: (copy: SignedEvent<EpochEvent>) => Promise<boolean>,
  budget: SignatureBudget,
): Promise<SignedEvent<EpochEvent> | undefined> {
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
    return candidate.trusted ?? (await canonicalCopy(candidate.copies, verifies, budget))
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
    if (isDenied(causal.deny, member, matches))
      return { reason: 'signer is denied in the causal state' }
    candidate.authentic = await authenticate(
      async (c) =>
        await verifyEpochSignature({ ...options, signed: c, signer: { memberKey: member.key } }),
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
      if (isDenied(causal.deny, entry, matches)) return { reason: ADD_KEY_DENIED }
      for (const member of causal.added.values()) {
        if (member.key === entry.key && isEffective(causal, member, matches)) {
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

async function foldEpochWithTarget({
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
  const matches = createDenialMatcherWithTarget({ target })

  const candidates = new Map<string, Candidate>()
  const otherEpochs = new Set<string>()
  const counted = new Set<string>()
  for (const entry of snapshotEntries(params.trusted ?? [])) {
    if (!isEpochEventShape(entry) || entry.event.e !== anchor.epoch) continue
    if (intrinsicRefusal(entry.event, did, anchor) !== null) continue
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
    const refusal = intrinsicRefusal(entry.event, did, anchor)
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
    const effective = !removed && !isDenied(union.deny, entry, matches)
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

async function foldEpochResultWithTarget({
  params,
  target,
}: FoldEpochWithTargetParams): Promise<FoldEpochResult | FoldEpochRefusal> {
  const detail = await foldEpochWithTarget({ params, target })
  if (!detail.ok) return detail
  const { reasons: _reasons, authentic: _authentic, ...result } = detail
  return result
}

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
  | { status: 'ok'; state: KeyState; skipped?: boolean }
  | { status: 'fail'; reason: string }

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
    const snapshot: StateSnapshot =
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
    const invalid = validateSnapshot({
      snapshot,
      generationKeys: [...generationKeys],
      generationCommitments: [...generationCommitments],
      recovery: prior.recovery,
      tombstones,
    })
    if (invalid != null) {
      return { status: 'fail', reason: invalid }
    }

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

    const matches = createDenialMatcherWithTarget({ target })
    const members = new Map<string, MemberState>()
    for (const { did: memberDID, key, add, lease } of snapshot.members) {
      const entry: MemberEntry = { did: memberDID, key, add, lease }
      const denied = snapshot.deny.some((denial) => matches(denial, entry))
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

async function foldLogWithTarget({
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
    head: merged.head,
    applied: merged.applied,
    pending: merged.pending,
    rejected: merged.rejected,
  }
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

export type ControllerFoldOptions = CryptoOptions & { foldScope?: ControllerFoldScope }

type VerifiedChain = {
  did: string
  log: FoldLogParams['input']
  result: Extract<FoldResult, { ok: true }>
}

export class ControllerFoldScope {
  #target = createKeyTarget()
  #verifiers = new WeakMap<CryptoProvider, CryptoProvider>()
  #chains = new WeakMap<CryptoProvider, Map<string, VerifiedChain>>()
  #epochs = new WeakMap<CryptoProvider, Map<string, Promise<FoldEpochDetail | FoldEpochRefusal>>>()
  #folds = new WeakMap<CryptoProvider, Map<string, Promise<FoldResult>>>()

  #verificationCrypto(crypto: CryptoProvider): CryptoProvider {
    let verifier = this.#verifiers.get(crypto)
    if (verifier == null) {
      const checks = new Map<string, Promise<Array<boolean>>>()
      verifier = {
        ...crypto,
        verifyBatch(items: Array<VerifyItem>): Promise<Array<boolean>> {
          const key = digestOf(
            items.map((item) => ({
              alg: item.alg,
              message: base64urlnopad.encode(item.message),
              signature: base64urlnopad.encode(item.signature),
              publicKey: base64urlnopad.encode(item.publicKey),
            })),
          )
          let checked = checks.get(key)
          if (checked == null) {
            checked = Promise.resolve().then(() => crypto.verifyBatch(items))
            checks.set(key, checked)
            checked.catch(() => checks.delete(key))
          }
          return checked.then((results) => [...results])
        },
      }
      this.#verifiers.set(crypto, verifier)
    }
    return verifier
  }

  async fold({ did, input, crypto = nobleCrypto }: FoldLogParams): Promise<FoldResult> {
    if (!isControllerLog(input) || input.events.length > MAX_LOG_EVENTS)
      return foldLog({ did, input, crypto })
    const log = snapshotLog(input)
    if (!isCanonicalizable({ value: log })) return foldLog({ did, input: log, crypto })
    const key = JSON.stringify([did, digestOf(log)])
    let folds = this.#folds.get(crypto)
    if (folds == null) {
      folds = new Map()
      this.#folds.set(crypto, folds)
    }
    let folded = folds.get(key)
    if (folded == null) {
      const prefix = this.#verifiedPrefix({ did, input: log, crypto })
      folded =
        prefix == null
          ? log.events.length === 0
            ? foldLogWithTarget({
                params: { did, input: log, crypto: this.#verificationCrypto(crypto) },
                target: this.#target,
              })
            : this.#withEpoch({ did, input: log, crypto })
          : Promise.resolve(prefix)
      folds.set(key, folded)
      folded.catch(() => folds.delete(key))
      if (log.events.length === 0) {
        folded.then(
          (result) => {
            if (!result.ok) return
            let chains = this.#chains.get(crypto)
            if (chains == null) {
              chains = new Map()
              this.#chains.set(crypto, chains)
            }
            chains.set(key, { did, log, result })
          },
          () => folds.delete(key),
        )
      }
    }
    return structuredClone(await folded)
  }

  #verifiedPrefix({ did, input, crypto = nobleCrypto }: FoldLogParams): FoldResult | undefined {
    if (input.events.length !== 0 || input.chain.length === 0) return undefined
    const wanted = digestOf(input)
    for (const verified of this.#chains.get(crypto)?.values() ?? []) {
      if (verified.did !== did || verified.log.chain.length < input.chain.length) continue
      const chain = verified.log.chain.slice(0, input.chain.length)
      if (digestOf({ chain, events: [] }) !== wanted) continue
      const states = verified.result.states.slice(0, chain.length)
      const head = states.at(-1)
      if (
        head == null ||
        states.length !== chain.length ||
        states.some((state, index) => state.digest !== digestOf(chain[index]?.event))
      )
        continue
      return { ok: true, states, head, applied: [], pending: 0, rejected: 0 }
    }
    return undefined
  }

  async #withEpoch({ did, input, crypto }: FoldLogParams): Promise<FoldResult> {
    const chain = await this.fold({ did, input: { chain: input.chain, events: [] }, crypto })
    if (!chain.ok) return chain
    const merged = await foldEpoch({
      did,
      chainStates: chain.states,
      events: input.events,
      crypto,
      foldScope: this,
    })
    if (!merged.ok) return { ok: false, reason: merged.reason, index: -1 }
    return { ...merged, states: chain.states }
  }

  async epoch({
    foldScope: _,
    crypto = nobleCrypto,
    ...input
  }: FoldEpochParams): Promise<FoldEpochDetail | FoldEpochRefusal> {
    if (
      !input.events.every(hasOnlyWireFields) ||
      (input.trusted !== undefined && !input.trusted.every(hasOnlyWireFields))
    ) {
      return { ok: false, reason: MALFORMED_LOG }
    }
    const params = {
      did: input.did,
      chainStates: structuredClone(input.chainStates),
      events: snapshotEntries(input.events),
      trusted: input.trusted === undefined ? undefined : snapshotEntries(input.trusted),
      limits: input.limits === undefined ? undefined : { ...input.limits },
      crypto: this.#verificationCrypto(crypto),
    }
    const content = {
      ...params,
      crypto: undefined,
      chainStates: params.chainStates.map((state) => ({
        ...state,
        deny: [...state.deny],
        members: [...state.members],
        tombstones: state.tombstones === undefined ? undefined : [...state.tombstones],
      })),
    }
    if (!isCanonicalizable({ value: content }))
      return foldEpochWithTarget({ params, target: this.#target })
    const key = digestOf(content)
    let epochs = this.#epochs.get(crypto)
    if (epochs == null) {
      epochs = new Map()
      this.#epochs.set(crypto, epochs)
    }
    let folded = epochs.get(key)
    if (folded == null) {
      folded = foldEpochWithTarget({ params, target: this.#target })
      epochs.set(key, folded)
      folded.catch(() => epochs.delete(key))
    }
    return structuredClone(await folded)
  }
}
