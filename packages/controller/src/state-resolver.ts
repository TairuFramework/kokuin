import type {
  DIDMethodResolverResolveHistoricParams,
  DIDMethodResolverResolveMemberHistoricParams,
  DIDMethodResolverResolveMemberParams,
  DIDMethodResolverResolveParams,
} from '@kokuin/token'
import {
  type DIDMethodResolver,
  documentDenied,
  IssuerKeyNotFoundError,
  type MemberQuery,
  normalizeDID,
  type ResolvedAgreementKey,
  type ResolvedHistoricMember,
  type ResolvedMember,
  type ResolvedSigningKey,
  type ResolveIssuerHeader,
  signingKeysOf,
} from '@kokuin/token'

import { DID_PREFIX, keyTarget } from './events.js'
import type { KeyState } from './fold.js'
import { decodeKey, tryDecodeKeyIn } from './keys.js'
import {
  CONTROLLER_AGREEMENT_ALGORITHMS,
  CONTROLLER_SIGNING_ALGORITHMS,
  MEMBER_PIN_ALGORITHMS,
} from './policy.js'

type TargetFromKidParams = { did: string; kid: string | undefined }

type HeadSigningKeyParams = { did: string; head: KeyState; kid?: string }

type HistoricSigningKeyParams = { did: string; view: FoldedView; kid?: string }

export const DID_METHOD = DID_PREFIX.slice('did:'.length, -1)

export type FoldedView = { states: Array<KeyState>; head: KeyState }

export const EPOCH_SATURATED = 'controller epoch is saturated'

export const MEMBER_NOT_EFFECTIVE = 'not an effective management member'

export const MEMBER_NOT_HISTORIC = 'not a historic management member'

function targetFromKid({ did, kid }: TargetFromKidParams): string | null {
  if (kid == null) {
    return null
  }
  if (!kid.startsWith('#')) {
    throw new IssuerKeyNotFoundError({
      message: `Controller ${did} kid is not a key fragment: ${kid}`,
    })
  }
  return kid
}

function headSigningKey({ did, head, kid }: HeadSigningKeyParams): string {
  const key = targetFromKid({ did, kid })
  if (key == null) {
    throw new IssuerKeyNotFoundError({ message: `Controller ${did} requires kid` })
  }
  const selected = head.keys.find((value) => keyTarget(value) === key)
  if (selected === undefined) {
    throw new IssuerKeyNotFoundError({
      message: `Controller ${did} kid names a key that is not current: ${kid}`,
    })
  }
  return selected
}

function historicSigningKey({
  did,
  view: { states, head },
  kid,
}: HistoricSigningKeyParams): string {
  const key = targetFromKid({ did, kid })
  if (key == null) {
    throw new IssuerKeyNotFoundError({ message: `Controller ${did} requires kid` })
  }
  for (let i = states.length - 1; i >= 0; i--) {
    const state = states[i]
    if (state === undefined || state.gen !== head.gen) {
      break
    }
    const selected = state.keys.find((value) => keyTarget(value) === key)
    if (selected !== undefined) {
      return selected
    }
  }
  throw new IssuerKeyNotFoundError({
    message: `Controller ${did} kid names a key outside the current generation: ${kid}`,
  })
}

const signingKeys = new WeakMap<KeyState, Map<string, ResolvedSigningKey>>()

export const KEY_REVOKED = 'kid names a key the controller has revoked'

export function signingKeyFrom({
  did,
  view,
  header,
  historic = false,
}: {
  did: string
  view: FoldedView
  header: ResolveIssuerHeader
  historic?: boolean
}): ResolvedSigningKey {
  const { head } = view
  if (head.keys.length === 0) {
    throw new Error(`Controller ${did} has no signing key`)
  }
  const selected = historic
    ? historicSigningKey({ did, view, kid: header.kid })
    : headSigningKey({ did, head, kid: header.kid })
  if (head.deny.has(keyTarget(selected))) {
    throw new IssuerKeyNotFoundError({
      message: `Controller ${did} ${KEY_REVOKED}: ${keyTarget(selected)}`,
    })
  }
  let decoded = signingKeys.get(head)
  const cached = decoded?.get(selected)
  if (cached !== undefined) {
    return { alg: cached.alg, publicKey: cached.publicKey.slice() }
  }
  const key = decodeKey(selected)
  if (!CONTROLLER_SIGNING_ALGORITHMS.includes(key.alg)) {
    throw new Error(`Controller ${did} signing key is not a signature algorithm: ${key.alg}`)
  }
  if (decoded === undefined) {
    decoded = new Map()
    signingKeys.set(head, decoded)
  }
  decoded.set(selected, { alg: key.alg, publicKey: key.publicKey })
  return { alg: key.alg, publicKey: key.publicKey.slice() }
}

export function agreementKeysFrom(did: string, head: KeyState): Array<ResolvedAgreementKey> {
  return head.agreement.flatMap((value) => {
    if (head.deny.has(keyTarget(value))) {
      return []
    }
    const key = decodeKey(value)
    if (!CONTROLLER_AGREEMENT_ALGORITHMS.includes(key.alg)) {
      throw new Error(`Controller ${did} publishes an unsupported agreement key: ${key.alg}`)
    }
    return { alg: key.alg, publicKey: key.publicKey, encoded: value }
  })
}

export function memberFrom(did: string, head: KeyState, query: MemberQuery): ResolvedMember {
  const refuse = (why: string) => {
    return new IssuerKeyNotFoundError({
      message: `Controller ${did} ${query.did} is ${MEMBER_NOT_EFFECTIVE}: ${why}`,
    })
  }
  if (query.gen !== head.gen) {
    throw refuse(`generation ${String(query.gen)} is not the current ${head.gen}`)
  }
  const member = head.members.get(query.add)
  if (member === undefined) {
    throw refuse(`no member was added by ${query.add}`)
  }
  if (!member.effective) {
    throw refuse(member.removed ? 'removed' : 'denied')
  }
  if (normalizeDID(member.did) !== normalizeDID(query.did)) {
    throw refuse(`incarnation ${query.add} is another DID`)
  }
  const key = tryDecodeKeyIn({
    value: member.key,
    signing: MEMBER_PIN_ALGORITHMS,
    agreement: CONTROLLER_AGREEMENT_ALGORITHMS,
  })
  if (key === undefined) throw new Error(`Unrecognised key encoding: ${member.key}`)
  if (!MEMBER_PIN_ALGORITHMS.includes(key.alg)) {
    throw refuse(`pinned key is not Ed25519: ${key.alg}`)
  }
  const [authorityKey] = signingKeysOf({ did: member.did, relationship: 'assertionMethod' }) ?? []
  if (authorityKey === undefined) throw refuse('missing authority key')
  return { leafKey: { alg: key.alg, publicKey: key.publicKey }, authorityKey, lease: member.lease }
}

export function historicMemberFrom(
  did: string,
  view: FoldedView,
  query: MemberQuery,
): ResolvedHistoricMember {
  const refuse = (cause?: unknown) => {
    return new IssuerKeyNotFoundError({
      message: `Controller ${did} ${query.did} is ${MEMBER_NOT_HISTORIC}`,
      options: {
        cause,
      },
    })
  }
  if (query.gen !== view.head.gen) throw refuse()
  const current = view.head.members.get(query.add)
  if (current !== undefined && !current.removed && !current.effective) throw refuse()
  const historic = view.states.findLast((state) => {
    return (
      state.gen === query.gen && (state.members.has(query.add) || state.tombstones?.has(query.add))
    )
  })
  const tombstone = view.head.tombstones?.get(query.add) ?? historic?.tombstones?.get(query.add)
  const member =
    current ??
    (tombstone === undefined
      ? historic?.members.get(query.add)
      : { ...tombstone, removed: true, effective: false })
  if (member === undefined) throw refuse()
  if (documentDenied({ deny: view.head.deny, did: member.did })) throw refuse()
  if (!member.removed && !member.effective) throw refuse()
  try {
    if (normalizeDID(member.did) !== normalizeDID(query.did)) throw refuse()
    const key = tryDecodeKeyIn({
      value: member.key,
      signing: MEMBER_PIN_ALGORITHMS,
      agreement: CONTROLLER_AGREEMENT_ALGORITHMS,
    })
    if (key === undefined) throw new Error(`Unrecognised key encoding: ${member.key}`)
    if (!MEMBER_PIN_ALGORITHMS.includes(key.alg)) throw refuse()
    const [authorityKey] = signingKeysOf({ did: member.did, relationship: 'assertionMethod' }) ?? []
    if (authorityKey === undefined) throw refuse()
    return {
      leafKey: { alg: key.alg, publicKey: key.publicKey },
      authorityKey,
      lease: member.lease,
      removed: current?.effective !== true,
    }
  } catch (cause) {
    throw refuse(cause)
  }
}

export type EffectiveMember = {
  did: string
  longForm: string
  key: string
  add: string
  lease: number
}

export type ListMembersParams = { did: string; at: number }

export type ControllerMethodResolver = DIDMethodResolver & {
  listMembers(params: ListMembersParams): Promise<Array<EffectiveMember>>
}

export function resolverOver(load: (did: string) => Promise<FoldedView>): ControllerMethodResolver {
  async function live(did: string): Promise<FoldedView> {
    const view = await load(did)
    if (view.head.saturated) {
      throw new Error(`${EPOCH_SATURATED}: ${did}`)
    }
    return view
  }
  return {
    method: DID_METHOD,
    async listMembers({ did, at }: ListMembersParams): Promise<Array<EffectiveMember>> {
      const { head } = await live(did)
      return [...head.members.values()]
        .filter((member) => member.effective && !member.removed && member.lease > at)
        .map((member) => ({
          did: normalizeDID(member.did),
          longForm: member.did,
          key: member.key,
          add: member.add,
          lease: member.lease,
        }))
        .sort((a, b) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0))
    },
    async resolve({
      did,
      header = {},
    }: DIDMethodResolverResolveParams): Promise<ResolvedSigningKey> {
      return signingKeyFrom({ did, view: await live(did), header })
    },
    async resolveHistoric({
      did,
      header = {},
    }: DIDMethodResolverResolveHistoricParams): Promise<ResolvedSigningKey> {
      return signingKeyFrom({ did, view: await live(did), header, historic: true })
    },
    async resolveDenySet(did: string): Promise<ReadonlySet<string>> {
      const denied = new Set<string>()
      for (const entry of (await live(did)).head.deny) {
        denied.add(entry)
        denied.add(normalizeDID(entry))
      }
      return denied
    },
    async resolveAgreementKey(did: string): Promise<Array<ResolvedAgreementKey>> {
      return agreementKeysFrom(did, (await live(did)).head)
    },
    async resolveMemberHistoric({ subject, member }: DIDMethodResolverResolveMemberHistoricParams) {
      return historicMemberFrom(subject, await live(subject), member)
    },
    async resolveMember({
      subject,
      member,
    }: DIDMethodResolverResolveMemberParams): Promise<ResolvedMember> {
      return memberFrom(subject, (await live(subject)).head, member)
    },
  }
}
