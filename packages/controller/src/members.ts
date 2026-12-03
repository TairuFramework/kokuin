import type { ResolvedSigningKey } from '@kokuin/token'
import { normalizeDID, signingKeysOf } from '@kokuin/token'
import { equalBytes } from '@sozai/bytes'

import { digestOf } from './canonical.js'
import {
  isKeyList,
  isMemberEntry,
  keyTarget,
  type MemberEntry,
  type StateSnapshot,
} from './events.js'
import { tryDecodeKeyIn } from './keys.js'
import { MEMBER_PIN_ALGORITHMS } from './policy.js'

/** What a non-reset rotate missing either half of its state snapshot fails with. */
export const ROTATE_NEEDS_SNAPSHOT = 'rotate carries no state snapshot'

/**
 * What a snapshot fails with when its shape is wrong: `m` not a list of {@link MemberEntry}, a pin
 * that is not an Ed25519 key, two entries for one `add` or one pinned key, or `d` not a key list.
 */
export const SNAPSHOT_MALFORMED = 'malformed state snapshot'

/** A snapshot member pinning a key on, or committed by, the generation's root chain. */
export const SNAPSHOT_MEMBER_KEY_IS_ROOT = 'snapshot member key is a root key'

/** A snapshot member whose DID is not a `did:key` or long-form `did:peer:4` carrying its pin. */
export const SNAPSHOT_MEMBER_DID_MISMATCH = 'snapshot member DID does not carry its key'

/** A rotate whose deny set leaves out a retired-key denial an earlier rotate checkpointed. */
export const SNAPSHOT_DROPS_RETIRED_KEY = 'snapshot drops a retired key denial'

/**
 * Whether `did` carries exactly `key` as its signing key: a `did:key` of that key, or a long-form
 * `did:peer:4` whose document carries that one Ed25519 signing key and no other. Everything else is
 * false — a short-form `did:peer:4` or a network-backed DID carries no key to check, and a document
 * carrying a second signing key would let a grant verifier that reads the DID rather than the pin
 * accept a key the log never admitted.
 *
 * Total: an identifier that claims to carry a key and does not (`signingKeysOf` throws on it) is
 * simply not a match.
 */
export function memberCarriesKey(did: string, key: string): boolean {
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

/**
 * `normalizeDID`, total: it reads a `did:peer:4` long form apart, and a deny entry is arbitrary wire
 * data. An entry it cannot read names nobody under canonical equivalence, so it compares as itself.
 */
function canonicalDID(did: string): string {
  try {
    return normalizeDID(did)
  } catch {
    return did
  }
}

/**
 * **The** predicate for "this denial targets this membership", and the only one: the member-revoke
 * guard and denial dominance use exactly this. True iff `entry` is `#` plus the member's pinned key,
 * or the member's DID under canonical DID equivalence (`normalizeDID`: the long and short forms of a
 * `did:peer:4` are one DID).
 *
 * Nothing broader. "Any DID containing that public key" is not an alias: anyone can manufacture a
 * document containing someone else's public key, so a `did:key` of a peer member's pin is a
 * different DID, denied through the key target or not at all.
 */
export function denialTargetsMember(entry: string, member: MemberEntry): boolean {
  return targets(entry, member, canonicalDID)
}

function targets(entry: string, member: MemberEntry, canonical: (did: string) => string): boolean {
  if (entry === keyTarget(member.key)) {
    return true
  }
  return entry.startsWith('did:') && canonical(entry) === canonical(member.did)
}

/** {@link denialTargetsMember}, as one fold asks it many times over. */
export type DenialMatcher = (entry: string, member: MemberEntry) => boolean

/**
 * {@link denialTargetsMember} with each DID canonicalised once. The predicate is the same; only the
 * work is shared. A fold asks it for every deny entry against every member it judges, and a hostile
 * entry can be a long-form `did:peer:4` close to the event byte limit, which `normalizeDID` decodes
 * in full on every call. Scoped to one fold by its caller, so the cache holds only strings that
 * fold was handed and dies with it.
 */
export function createDenialMatcher(): DenialMatcher {
  const canonical = new Map<string, string>()
  const canonicalOnce = (did: string): string => {
    let value = canonical.get(did)
    if (value === undefined) {
      value = canonicalDID(did)
      canonical.set(did, value)
    }
    return value
  }
  return (entry, member) => targets(entry, member, canonicalOnce)
}

/**
 * Every root key a member pin must stay clear of, for one generation: each `k`/`ka` on its chain,
 * each commitment in an `n`, and the inception's recovery commitment (one recovery key per profile
 * for its life, so a root key in every generation).
 */
export type RootKeySet = {
  keys: ReadonlySet<string>
  /** Digests, as `n` carries them. */
  commitments: ReadonlySet<string>
  /** A digest, as `r` carries it. */
  recovery: string
}

/**
 * Whether `key` is a root key of the generation `root` describes. **The** disjointness test: a
 * snapshot's members and an epoch's adds are judged by exactly this, so the two paths that admit a
 * member cannot drift apart on which keys a management device may never hold.
 */
export function isRootKey(key: string, root: RootKeySet): boolean {
  if (root.keys.has(key)) {
    return true
  }
  const digest = digestOf(key)
  return root.commitments.has(digest) || digest === root.recovery
}

export type ValidateSnapshotParams = {
  snapshot: StateSnapshot
  /** Every `k`/`ka` on the current generation's chain, including the event carrying the snapshot. */
  generationKeys: Array<string>
  /** Every `n` on the current generation's chain, including the event carrying the snapshot. */
  generationCommitments: Array<string>
  /**
   * The inception's recovery commitment (`r`, `KeyState.recovery`). Kept apart from
   * `generationCommitments` because it is not a generation's: one recovery key per profile for its
   * life, so it is a root key across every generation, the reset that reveals it included.
   */
  recovery: string
  /**
   * The retired-key denials the snapshot must keep: the prior chain state's key-target denials that
   * name a key in `generationKeys`. Empty on a reset, which opens a new generation.
   */
  tombstones: ReadonlySet<string>
}

/**
 * Judge a state snapshot against the generation it lands on: `null` when it may become the state,
 * else the fold reason. Total on wire data — `snapshot` arrives from `JSON.parse` like everything
 * else on the log, so no part of it is trusted to have the type it claims.
 *
 * Rules, in order:
 *
 * - **Shape** ({@link SNAPSHOT_MALFORMED}): `members` and optional `removed` contain Ed25519
 *   entries, with no duplicate `add` across either list. Only live entries require unique pins,
 *   preventing self-renewal through an alias. `deny` is a key list.
 * - **Disjoint from root** ({@link SNAPSHOT_MEMBER_KEY_IS_ROOT}): no pin is a `k`/`ka` on the
 *   generation's chain, committed in one of its `n`, or the recovery key the inception commits. A
 *   management device never holds a root key, so member authority and root authority cannot be
 *   confused for each other.
 * - **The DID carries the pin** ({@link SNAPSHOT_MEMBER_DID_MISMATCH}): see {@link memberCarriesKey}.
 * - **Checkpointed retirements stay** ({@link SNAPSHOT_DROPS_RETIRED_KEY}): every tombstone is in
 *   `deny`. Historic resolution would otherwise accept fresh tokens signed with a retired key again,
 *   and the chain alone enforces it, so a pruned and a full store agree. Holder DID denials carry no
 *   such rule: dropping one is a deliberate re-authorisation.
 */
export function validateSnapshot(params: ValidateSnapshotParams): string | null {
  const { snapshot, generationKeys, generationCommitments, recovery, tombstones } = params
  const members: unknown = snapshot.members
  const removed: unknown = snapshot.removed === undefined ? [] : snapshot.removed
  const deny: unknown = snapshot.deny
  if (!Array.isArray(members) || !Array.isArray(removed) || !isKeyList(deny)) {
    return SNAPSHOT_MALFORMED
  }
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
