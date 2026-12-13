import { normalizeDID } from '@kokuin/token'

import { createRotate, type SignedEvent } from './events.js'
import { type FoldResult, foldLog, snapshotOf } from './fold.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import { snapshotLog } from './log-snapshot.js'

type FoldDeviceChainParams = {
  did: string
  input: Array<SignedEvent>
  options?: ControllerFoldOptions
}

export type DeviceRevokeIndicesParams = {
  did: string
  chain: Array<SignedEvent>
  subject: string
} & ControllerFoldOptions
export type DeviceRevokeIndexParams = {
  did: string
  chain: Array<SignedEvent>
  subject: string
} & ControllerFoldOptions

async function foldDeviceChain({
  did,
  input,
  options = {},
}: FoldDeviceChainParams): Promise<FoldResult> {
  const chain = snapshotLog({ chain: input, events: [] }).chain
  const folded = await foldLog({ ...options, did, input: { chain, events: [] } })
  if (!folded.ok) return folded
  const index = chain.findIndex(({ event }, index) => event.t !== (index === 0 ? 'icp' : 'rot'))
  return index === -1
    ? folded
    : { ok: false, reason: 'device revoke requires a root-only chain', index }
}

function deniesSubject(deny: ReadonlySet<string>, subject: string): boolean {
  const canonical = normalizeDID(subject)
  return [...deny].some((entry) => normalizeDID(entry) === canonical)
}

export async function deviceRevokeIndices({
  did,
  chain: suppliedChain,
  subject,
  ...options
}: DeviceRevokeIndicesParams): Promise<Array<number>> {
  const chain = snapshotLog({ chain: suppliedChain, events: [] }).chain
  const folded = await foldDeviceChain({ did, input: chain, options })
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

export async function deviceRevokeIndex({
  did,
  chain,
  subject,
  ...options
}: DeviceRevokeIndexParams): Promise<number | undefined> {
  return (await deviceRevokeIndices({ ...options, did, chain, subject }))[0]
}

export type CreateDeviceRevokeParams = ControllerFoldOptions & {
  seed: Uint8Array
  profile: number
  did: string
  chain: Array<SignedEvent>
  subject: string
}

export async function createDeviceRevoke({
  seed,
  profile,
  did,
  chain,
  subject,
  crypto,
  foldScope,
}: CreateDeviceRevokeParams): Promise<SignedEvent> {
  chain = snapshotLog({ chain, events: [] }).chain
  const folded = await foldDeviceChain({ did, input: chain, options: { crypto, foldScope } })
  if (!folded.ok) throw new Error(folded.reason)
  const head = folded.head
  if (deniesSubject(head.deny, subject))
    throw new Error('createDeviceRevoke: subject already denied')
  const prior = chain.at(-1)
  if (prior == null) throw new Error('Missing controller head')
  return await createRotate({
    crypto,
    seed,
    profile,
    did,
    prior: prior.event,
    snapshot: { ...snapshotOf({ state: head }), deny: [...head.deny, subject] },
  })
}
