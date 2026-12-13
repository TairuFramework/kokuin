import type { ResolvedSigningKey } from '@kokuin/token'
import { normalizeDID, signingKeysOf } from '@kokuin/token'
import { equalBytes } from '@sozai/bytes'

import { digestOf } from './canonical.js'
import {
  isKeyList,
  isKeyTarget,
  isMemberEntry,
  keyTarget,
  type MemberEntry,
  type StateSnapshot,
} from './events.js'
import type { KeyState } from './fold.js'
import { tryDecodeKeyIn } from './keys.js'
import { MEMBER_PIN_ALGORITHMS } from './policy.js'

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

export function namesRoot({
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

export const memberMatching = { withTarget: createDenialMatcherWithTarget }
