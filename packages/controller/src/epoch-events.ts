import type { CryptoOptions, ResolvedSigningKey } from '@kokuin/token'
import { AUTHORITY_KEY_ALGORITHM, encodePublicKey } from '@kokuin/token'

import { canonicalBytes, isCanonicalizable } from './canonical.js'
import { authorityPath, DerivedKeys } from './derivation.js'
import { ControllerErrors } from './error-registry.js'
import { isKeyTarget, type SignedEvent, signEvent, verifySignatures } from './events.js'
import type { KeyState } from './fold.js'
import { MAX_EVENT_BYTES, MAX_EVENT_PARENTS, MAX_EVENT_SIGNATURES } from './limits.js'
import { CONTROLLER_SIGNING_ALGORITHM, CONTROLLER_SIGNING_ALGORITHMS } from './policy.js'

export type EpochSignatureSigner =
  { rootKeys: Array<string> } | { memberAuthorityKey: ResolvedSigningKey }
type BuildEventParams<TEvent extends EpochEvent> = Pick<TEvent, 't'> & {
  signer: EpochSigner
  options2: BuildBase
  fields: Body<TEvent>
}

export type EpochEventType = 'add' | 'ren' | 'rmv' | 'rev'

const EPOCH_EVENT_TYPES: ReadonlySet<unknown> = new Set<EpochEventType>([
  'add',
  'ren',
  'rmv',
  'rev',
])

export type EpochEventCommon = {
  v: 1
  t: EpochEventType
  i: string
  g: number
  e: string
  p: Array<string>
  crit: boolean
  by?: string
}

export type AddEvent = EpochEventCommon & {
  t: 'add'
  did: string
  key: string
  lease: number
}

export type RenewEvent = EpochEventCommon & {
  t: 'ren'
  add: string
  lease: number
}

export type RemoveEvent = EpochEventCommon & {
  t: 'rmv'
  add: string
}

export type RevokeEvent = EpochEventCommon & {
  t: 'rev'
  x: string
}

export type EpochEvent = AddEvent | RenewEvent | RemoveEvent | RevokeEvent

export type EpochSigner =
  | { root: { seed: Uint8Array; profile: number } }
  | { member: { authorityPrivateKey: Uint8Array; add: string } }

type BuildBase = CryptoOptions & { did: string; head: KeyState; parents: Array<string> }

export type CreateAddParams = BuildBase & {
  seed: Uint8Array
  profile: number
  member: { did: string; key: string; lease: number }
}

export type CreateRenewParams = BuildBase & { signer: EpochSigner; add: string; lease: number }

export type CreateRemoveParams = BuildBase & { signer: EpochSigner; add: string }

export type CreateRevokeParams = BuildBase & { signer: EpochSigner; target: string }

type Body<TEvent extends EpochEvent> = Omit<TEvent, keyof EpochEventCommon>

async function buildEvent<TEvent extends EpochEvent>({
  t,
  signer,
  options2: { did, head, parents, crypto },
  fields,
}: BuildEventParams<TEvent>): Promise<SignedEvent<TEvent>> {
  if (parents.length === 0) {
    throw ControllerErrors.create('INVALID_EPOCH_EVENT', {
      message: 'Epoch event: at least one parent is required -- the epoch digest at minimum',
    })
  }
  const p = [...new Set(parents)].sort()

  const keys = new DerivedKeys()
  try {
    let privateKey: Uint8Array
    if ('root' in signer) {
      const { seed, profile } = signer.root
      const pair = keys.derive({
        seed,
        path: authorityPath({ profile, gen: head.keyGen, seq: head.keySeq }),
        alg: CONTROLLER_SIGNING_ALGORITHM,
      })
      const derived = encodePublicKey({
        publicKey: pair.publicKey,
        alg: CONTROLLER_SIGNING_ALGORITHM,
      })
      if (!(head.keys.length === 1 && head.keys[0] === derived)) {
        throw ControllerErrors.create('CONTROLLER_KEY_MISMATCH', {
          message:
            `Epoch event: the key at (gen ${head.keyGen}, seq ${head.keySeq}) is not the head's only ` +
            'published key -- pass the folded head, whose keyGen / keySeq name the active authority key',
        })
      }
      privateKey = pair.privateKey
    } else {
      privateKey = signer.member.authorityPrivateKey
    }

    const common: EpochEventCommon = {
      v: 1,
      t,
      i: did,
      g: head.gen,
      e: head.epoch,
      p,
      crit: true,
    }
    const event = {
      ...common,
      ...('member' in signer ? { by: signer.member.add } : {}),
      ...fields,
    } as TEvent
    const signed: SignedEvent<TEvent> = {
      event,
      sigs: await signEvent(event, [{ alg: CONTROLLER_SIGNING_ALGORITHM, privateKey }], { crypto }),
    }
    if (!isEpochEventShape(signed)) {
      throw ControllerErrors.create('INVALID_EPOCH_EVENT', {
        message:
          `Epoch event: the ${t} built is not a well-formed epoch event -- check the parent count ` +
          `(at most ${MAX_EVENT_PARENTS} distinct), integer leases and the ${MAX_EVENT_BYTES}-byte body limit`,
      })
    }
    return signed
  } finally {
    keys.wipe()
  }
}

export async function createAdd({
  seed,
  profile,
  member,
  ...base
}: CreateAddParams): Promise<SignedEvent<AddEvent>> {
  return await buildEvent<AddEvent>({
    t: 'add',
    signer: { root: { seed, profile } },
    options2: base,
    fields: {
      did: member.did,
      key: member.key,
      lease: member.lease,
    },
  })
}

export async function createRenew({
  signer,
  add,
  lease,
  ...base
}: CreateRenewParams): Promise<SignedEvent<RenewEvent>> {
  return await buildEvent<RenewEvent>({
    t: 'ren',
    signer,
    options2: base,
    fields: { add, lease },
  })
}

export async function createRemove({
  signer,
  add,
  ...base
}: CreateRemoveParams): Promise<SignedEvent<RemoveEvent>> {
  return await buildEvent<RemoveEvent>({
    t: 'rmv',
    signer,
    options2: base,
    fields: { add },
  })
}

export async function createRevoke({
  signer,
  target,
  ...base
}: CreateRevokeParams): Promise<SignedEvent<RevokeEvent>> {
  if (target.startsWith('#') && !isKeyTarget(target)) throw new Error('malformed key denial')
  return await buildEvent<RevokeEvent>({
    t: 'rev',
    signer,
    options2: base,
    fields: { x: target },
  })
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isStringList(value: unknown, max: number): value is Array<string> {
  return Array.isArray(value) && value.length <= max && value.every((e) => typeof e === 'string')
}

function isSeconds(value: unknown): boolean {
  return Number.isSafeInteger(value) && (value as number) >= 0
}

function hasTypeFields(event: Record<string, unknown>): boolean {
  switch (event.t) {
    case 'add':
      return (
        typeof event.did === 'string' && typeof event.key === 'string' && isSeconds(event.lease)
      )
    case 'ren':
      return typeof event.add === 'string' && isSeconds(event.lease)
    case 'rmv':
      return typeof event.add === 'string'
    case 'rev':
      return typeof event.x === 'string' && (!event.x.startsWith('#') || isKeyTarget(event.x))
    default:
      return false
  }
}

export function isEpochEventShape(value: unknown): value is SignedEvent<EpochEvent> {
  if (!isRecord(value) || !isRecord(value.event)) {
    return false
  }
  const { event, sigs } = value
  if (
    !isStringList(sigs, MAX_EVENT_SIGNATURES) ||
    sigs.length === 0 ||
    value.recoveryKey !== undefined
  ) {
    return false
  }
  if (
    event.v !== 1 ||
    !EPOCH_EVENT_TYPES.has(event.t) ||
    typeof event.i !== 'string' ||
    !isSeconds(event.g) ||
    typeof event.e !== 'string' ||
    event.crit !== true ||
    (event.by !== undefined && typeof event.by !== 'string')
  ) {
    return false
  }
  const p = event.p
  if (!isStringList(p, MAX_EVENT_PARENTS) || p.length === 0 || new Set(p).size !== p.length) {
    return false
  }
  if (!hasTypeFields(event)) {
    return false
  }
  return isCanonicalizable({ value: event }) && canonicalBytes(event).length <= MAX_EVENT_BYTES
}

export type VerifyEpochSignatureParams = {
  signed: SignedEvent<EpochEvent>
  signer: EpochSignatureSigner
} & CryptoOptions

export async function verifyEpochSignature({
  signer,
  signed,
  ...options
}: VerifyEpochSignatureParams): Promise<boolean> {
  const { event, sigs } = signed
  if (!isRecord(event) || !Array.isArray(sigs) || sigs.length > MAX_EVENT_SIGNATURES) {
    return false
  }
  if ('rootKeys' in signer) {
    return (
      signer.rootKeys.length === 1 &&
      sigs.length === 1 &&
      event.by === undefined &&
      (await verifySignatures({
        ...options,
        event,
        sigs,
        keys: signer.rootKeys,
      }))
    )
  }
  return (
    signer.memberAuthorityKey.alg === AUTHORITY_KEY_ALGORITHM &&
    sigs.length === 1 &&
    typeof event.by === 'string' &&
    (await verifySignatures({
      ...options,
      event,
      sigs,
      keys: [encodePublicKey(signer.memberAuthorityKey)],
      signing: CONTROLLER_SIGNING_ALGORITHMS,
    }))
  )
}
