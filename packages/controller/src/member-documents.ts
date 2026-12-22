import { decodePeer4, isPeer4DID, isShortPeer4DID, normalizeDID } from '@kokuin/token'

import type { MemberEntry, StateSnapshot } from './events.js'

export const SNAPSHOT_MEMBER_DID_MISMATCH = 'snapshot member DID does not carry its key'
export const SNAPSHOT_MEMBER_DOCUMENT_MISSING = 'snapshot member document is missing'
export const SNAPSHOT_MEMBER_DOCUMENT_REPEATED = 'snapshot repeats a member document'

export type MemberDocument = { did: string }

export type ResolveMemberDocumentsParams = {
  snapshot: StateSnapshot
  carried: ReadonlyMap<string, MemberDocument>
}
export type ResolvedMemberDocuments =
  | { ok: true; snapshot: StateSnapshot; documents: ReadonlyMap<string, MemberDocument> }
  | { ok: false; reason: string }

export function resolveMemberDocuments({
  snapshot,
  carried,
}: ResolveMemberDocumentsParams): ResolvedMemberDocuments {
  let additions: Map<string, MemberDocument> | undefined
  const members: Array<MemberEntry> = []
  const removed: Array<MemberEntry> = []
  for (const [entries, result] of [
    [snapshot.members, members],
    [snapshot.removed ?? [], removed],
  ] as const) {
    for (const entry of entries) {
      const { did } = entry
      if (!isPeer4DID(did)) return { ok: false, reason: SNAPSHOT_MEMBER_DID_MISMATCH }
      const documents = additions ?? carried
      if (isShortPeer4DID(did)) {
        const document = documents.get(did)
        if (document === undefined) return { ok: false, reason: SNAPSHOT_MEMBER_DOCUMENT_MISSING }
        result.push({ ...entry, did: document.did })
      } else {
        let shortForm: string
        try {
          shortForm = decodePeer4({ longForm: did }).shortForm
        } catch {
          return { ok: false, reason: SNAPSHOT_MEMBER_DID_MISMATCH }
        }
        if (documents.has(shortForm))
          return { ok: false, reason: SNAPSHOT_MEMBER_DOCUMENT_REPEATED }
        additions ??= new Map(carried)
        additions.set(shortForm, { did })
        result.push(entry)
      }
    }
  }
  return {
    ok: true,
    snapshot: {
      ...snapshot,
      members,
      removed: snapshot.removed === undefined ? undefined : removed,
    },
    documents: additions ?? carried,
  }
}

export type EncodeMemberDocumentsParams = ResolveMemberDocumentsParams & {
  context: 'createRotate' | 'createReset'
}
export function encodeMemberDocuments({
  snapshot,
  carried,
  context,
}: EncodeMemberDocumentsParams): StateSnapshot {
  const added = new Set<string>()
  function encode(entry: MemberEntry): MemberEntry {
    if (!isPeer4DID(entry.did) || isShortPeer4DID(entry.did))
      throw new Error(`${context}: member DID must be a long form`)
    const did = normalizeDID(entry.did)
    if (carried.has(did) || added.has(did)) return { ...entry, did }
    added.add(did)
    return entry
  }
  return {
    ...snapshot,
    members: snapshot.members.map(encode),
    removed: snapshot.removed?.map(encode),
  }
}
