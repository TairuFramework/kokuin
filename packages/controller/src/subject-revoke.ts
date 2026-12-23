import { normalizeDID } from '@kokuin/token'

import { createRotate, type SignedEvent } from './events.js'
import { type FoldResult, foldLog, snapshotOf } from './fold.js'
import { foldError } from './fold-error.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import { snapshotLog } from './log-snapshot.js'

type FoldSubjectChainParams = {
  did: string
  input: Array<SignedEvent>
  options?: ControllerFoldOptions
}

export type SubjectRevokeIndicesParams = {
  did: string
  chain: Array<SignedEvent>
  subject: string
} & ControllerFoldOptions
export type SubjectRevokeIndexParams = {
  did: string
  chain: Array<SignedEvent>
  subject: string
} & ControllerFoldOptions

async function foldSubjectChain({
  did,
  input,
  options = {},
}: FoldSubjectChainParams): Promise<FoldResult> {
  const chain = snapshotLog({ chain: input, events: [] }).chain
  const folded = await foldLog({ ...options, did, input: { chain, events: [] } })
  if (!folded.ok) return folded
  const index = chain.findIndex(({ event }, index) => event.t !== (index === 0 ? 'icp' : 'rot'))
  return index === -1
    ? folded
    : { ok: false, reason: 'subject revoke requires a root-only chain', index }
}

function deniesSubject(deny: ReadonlySet<string>, subject: string): boolean {
  const canonical = normalizeDID(subject)
  return [...deny].some((entry) => normalizeDID(entry) === canonical)
}

export async function subjectRevokeIndices({
  did,
  chain: suppliedChain,
  subject,
  ...options
}: SubjectRevokeIndicesParams): Promise<Array<number>> {
  const chain = snapshotLog({ chain: suppliedChain, events: [] }).chain
  const folded = await foldSubjectChain({ did, input: chain, options })
  if (!folded.ok) return []
  const indices: Array<number> = []
  for (let index = 1; index < chain.length; index++) {
    const state = folded.states[index]
    const prior = folded.states[index - 1]
    if (
      chain[index]?.event.t === 'rot' &&
      state != null &&
      prior != null &&
      state.gen === prior.gen &&
      deniesSubject(state.deny, subject) &&
      !deniesSubject(prior.deny, subject)
    ) {
      indices.push(index)
    }
  }
  return indices
}

export async function subjectRevokeIndex({
  did,
  chain,
  subject,
  ...options
}: SubjectRevokeIndexParams): Promise<number | undefined> {
  return (await subjectRevokeIndices({ ...options, did, chain, subject }))[0]
}

export type CreateSubjectRevokeParams = ControllerFoldOptions & {
  seed: Uint8Array
  profile: number
  did: string
  chain: Array<SignedEvent>
  subject: string
}

export async function createSubjectRevoke({
  seed,
  profile,
  did,
  chain,
  subject,
  crypto,
  foldScope,
}: CreateSubjectRevokeParams): Promise<SignedEvent> {
  chain = snapshotLog({ chain, events: [] }).chain
  const folded = await foldSubjectChain({ did, input: chain, options: { crypto, foldScope } })
  if (!folded.ok) throw foldError(folded.reason, folded.reason)
  const head = folded.head
  if (deniesSubject(head.deny, subject))
    throw new Error('createSubjectRevoke: subject already denied')
  const prior = chain.at(-1)
  if (prior == null) throw new Error('Missing controller head')
  return await createRotate({
    crypto,
    seed,
    profile,
    did,
    state: head,
    prior: prior.event,
    snapshot: { ...snapshotOf({ state: head }), deny: [...head.deny, subject] },
  })
}
