import {
  type CryptoProvider,
  nobleCrypto,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  type SignItem,
  type VerifyItem,
} from '@kokuin/crypto'
import {
  CONTROLLER_DID_PREFIX,
  type CryptoOptions,
  type DIDString,
  decodeMultibase,
  encodeMultibase,
  encodePublicKey,
} from '@kokuin/token'
import { blake3 } from '@noble/hashes/blake3.js'
import { LRUCache } from '@sozai/cache'
import { fromB64U, toB64U } from '@sozai/codec'

import { canonicalBytes, digestOf, isCanonicalizable } from './canonical.js'
import { cloneData } from './clone-data.js'
import {
  agreementPath,
  authorityPath,
  type DerivedKeyPair,
  DerivedKeys,
  recoveryPath,
} from './derivation.js'
import type { EpochEventCommon } from './epoch-events.js'
import { ControllerErrors } from './error-registry.js'
import type { KeyState } from './fold-log.js'
import { tryDecodeKeyIn } from './keys.js'
import { encodeMemberDocuments } from './member-documents.js'
import {
  CONTROLLER_AGREEMENT_ALGORITHM,
  CONTROLLER_AGREEMENT_ALGORITHMS,
  CONTROLLER_SIGNING_ALGORITHM,
  CONTROLLER_SIGNING_ALGORITHMS,
} from './policy.js'

export type VerifySignaturesParams = {
  signing?: ReadonlyArray<SignatureAlgorithmName>
  algorithms?: SignatureAlgorithms
  event: EventCommon | EpochEventCommon
  sigs: Array<string>
  keys: Array<string>
} & CryptoOptions
export type CreateResetParams = {
  seed: Uint8Array
  profile: number
  gen: number
  snapshot?: StateSnapshot
} & CryptoOptions

export type EventType = 'icp' | 'rot'

export type EventCommon = {
  v: 1
  t: EventType
  i?: string
  g: number
  s: number
  p?: string
  crit: boolean
}

export type InceptionEvent = EventCommon & {
  t: 'icp'
  k: Array<string>
  ka: Array<string>
  n: Array<string>
  kt: number
  nt: number
  r: string
}

export type SignedEvent<TEvent extends EventCommon | EpochEventCommon = EventCommon> = {
  event: TEvent
  sigs: Array<string>
  recoveryKey?: string
}

export type SigningKey = { alg: SignatureAlgorithmName; privateKey: Uint8Array }

export async function signEvent(
  event: EventCommon | EpochEventCommon,
  keys: Array<SigningKey>,
  options: CryptoOptions = {},
): Promise<Array<string>> {
  const bytes = canonicalBytes(event)
  const batches = new Map<
    SignatureAlgorithmName,
    { items: Array<SignItem>; indices: Array<number> }
  >()
  try {
    for (const [index, { alg, privateKey }] of keys.entries()) {
      let batch = batches.get(alg)
      if (batch === undefined) {
        batch = { items: [], indices: [] }
        batches.set(alg, batch)
      }
      batch.items.push({ privateKey: new Uint8Array(privateKey), message: bytes })
      batch.indices.push(index)
    }
    const signatures: Array<string> = new Array(keys.length)
    for (const [alg, { items, indices }] of batches) {
      const signed = await (options.crypto ?? nobleCrypto).signBatch({ alg, items })
      if (signed.length !== items.length) {
        throw ControllerErrors.create('SIGNING_PROVIDER_FAILED', {
          message: `Signing provider returned ${signed.length} signatures for ${items.length} ${alg} keys`,
        })
      }
      for (const [index, position] of indices.entries()) {
        const signature = signed[index]
        if (signature === undefined) {
          throw ControllerErrors.create('SIGNING_PROVIDER_FAILED', {
            message: `Signing provider omitted signature ${index} for ${alg}`,
          })
        }
        signatures[position] = toB64U(signature)
      }
    }
    return signatures
  } finally {
    for (const { items } of batches.values()) {
      for (const { privateKey } of items) privateKey.fill(0)
    }
  }
}

function isEnforcedThreshold(threshold: unknown, keys: Array<string>): boolean {
  return keys.length === 1 && threshold === 1
}

export function isKeyList(value: unknown): value is Array<string> {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string')
}

function verifyAgreementKeys(ka: Array<string>): boolean {
  if (!isKeyList(ka) || ka.length !== 1) {
    return false
  }
  for (const entry of ka) {
    const key = tryDecodeKeyIn({
      value: entry,
      signing: [],
      agreement: CONTROLLER_AGREEMENT_ALGORITHMS,
    })
    if (key == null) {
      return false
    }
  }
  return true
}

const verified = new WeakMap<CryptoProvider, LRUCache<string, true>>()
const encoder = new TextEncoder()

function signatureMemo(crypto: CryptoProvider): LRUCache<string, true> {
  let memo = verified.get(crypto)
  if (memo === undefined) {
    memo = new LRUCache({ maxEntries: 1024 })
    verified.set(crypto, memo)
  }
  return memo
}

/** @internal */
export function shareSignatureMemo(wrapper: CryptoProvider, crypto: CryptoProvider): void {
  verified.set(wrapper, signatureMemo(crypto))
}

function verificationDigest({ alg, publicKey, message, signature }: VerifyItem): string {
  const hash = blake3.create()
  const length = new DataView(new ArrayBuffer(8))
  for (const field of [encoder.encode(JSON.stringify(alg)), publicKey, message, signature]) {
    length.setBigUint64(0, BigInt(field.byteLength))
    hash.update(new Uint8Array(length.buffer)).update(field)
  }
  return toB64U(hash.digest())
}

export async function verifySignatures({
  event,
  sigs,
  keys,
  signing = CONTROLLER_SIGNING_ALGORITHMS,
  algorithms,
  ...options
}: VerifySignaturesParams): Promise<boolean> {
  if (!Array.isArray(sigs) || !Array.isArray(keys)) {
    return false
  }
  if (sigs.length !== 1 || keys.length !== 1) {
    return false
  }
  if (!isCanonicalizable({ value: event })) {
    return false
  }
  const bytes = canonicalBytes(event)
  const items: Array<VerifyItem> = []
  for (const [i, sig] of sigs.entries()) {
    try {
      const encodedKey = keys[i]
      if (encodedKey == null) {
        return false
      }
      const key = tryDecodeKeyIn({ value: encodedKey, signing, agreement: [], algorithms })
      if (key == null) {
        return false
      }
      const signature = fromB64U(sig)
      if (toB64U(signature) !== sig) {
        return false
      }
      items.push({
        alg: key.alg,
        signature,
        message: bytes,
        publicKey: key.publicKey,
      })
    } catch {
      return false
    }
  }
  const crypto = options.crypto ?? nobleCrypto
  const memo = signatureMemo(crypto)
  const pending = items
    .map((item) => ({ item, digest: verificationDigest(item) }))
    .filter(({ digest }) => memo.get(digest) === undefined)
  for (let index = 0; index < pending.length; index += 4) {
    const batch = pending.slice(index, index + 4)
    const results = await crypto.verifyBatch(batch.map(({ item }) => item))
    if (results.length !== batch.length || !batch.every((_, i) => results[i] === true)) {
      return false
    }
    for (const { digest } of batch) memo.set(digest, true)
  }
  return true
}

export type CreateInceptionParams = { seed: Uint8Array; profile: number } & CryptoOptions

export async function createInception({
  profile,
  seed,
  ...options
}: CreateInceptionParams): Promise<SignedEvent<InceptionEvent>> {
  const keys = new DerivedKeys()
  try {
    const { event, current } = inceptionMaterial({ seed, profile, keys })
    return {
      event,
      sigs: await signEvent(
        event,
        [{ alg: CONTROLLER_SIGNING_ALGORITHM, privateKey: current.privateKey }],
        options,
      ),
    }
  } finally {
    keys.wipe()
  }
}

export type InceptionMaterial = {
  event: InceptionEvent
  current: DerivedKeyPair
  next: DerivedKeyPair
  recovery: DerivedKeyPair
  agreement: DerivedKeyPair
}

export type InceptionMaterialParams = DidForParams & { keys: DerivedKeys }

export function inceptionMaterial({
  seed,
  profile,
  keys,
}: InceptionMaterialParams): InceptionMaterial {
  const current = keys.derive({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 0 }),
    alg: CONTROLLER_SIGNING_ALGORITHM,
  })
  const recovery = keys.derive({
    seed,
    path: recoveryPath(profile),
    alg: CONTROLLER_SIGNING_ALGORITHM,
  })
  const next = keys.derive({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: CONTROLLER_SIGNING_ALGORITHM,
  })
  const agreement = keys.derive({
    seed,
    path: agreementPath({ profile, gen: 0, seq: 0 }),
    alg: CONTROLLER_AGREEMENT_ALGORITHM,
  })

  const event: InceptionEvent = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [encodePublicKey({ publicKey: current.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })],
    ka: [encodePublicKey({ publicKey: agreement.publicKey, alg: CONTROLLER_AGREEMENT_ALGORITHM })],
    n: [
      digestOf(encodePublicKey({ publicKey: next.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })),
    ],
    kt: 1,
    nt: 1,
    r: digestOf(
      encodePublicKey({ publicKey: recovery.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM }),
    ),
  }
  return { event, current, next, recovery, agreement }
}

export function didFromInception(event: InceptionEvent): DIDString {
  return `${CONTROLLER_DID_PREFIX}${digestOf(event)}`
}

export type DidForParams = { seed: Uint8Array; profile: number }

export function didFor({ profile, seed }: DidForParams): DIDString {
  const keys = new DerivedKeys()
  try {
    return didFromInception(inceptionMaterial({ seed, profile, keys }).event)
  } finally {
    keys.wipe()
  }
}

export type VerifyInceptionParams = {
  signed: SignedEvent<InceptionEvent>
  did: string
} & CryptoOptions

export async function verifyInception({
  did,
  signed,
  ...options
}: VerifyInceptionParams): Promise<boolean> {
  if (signed.event.t !== 'icp' || signed.event.i !== undefined) {
    return false
  }
  if (signed.event.g !== 0 || signed.event.s !== 0) {
    return false
  }
  if (
    !isKeyList(signed.event.k) ||
    !isKeyList(signed.event.n) ||
    typeof signed.event.r !== 'string'
  ) {
    return false
  }
  if (
    !isEnforcedThreshold(signed.event.kt, signed.event.k) ||
    !isEnforcedThreshold(signed.event.nt, signed.event.n)
  ) {
    return false
  }
  if (didFromInception(signed.event) !== did) {
    return false
  }
  if (!verifyAgreementKeys(signed.event.ka)) {
    return false
  }
  return await verifySignatures({
    ...options,
    event: signed.event,
    sigs: signed.sigs,
    keys: signed.event.k,
  })
}

export type MemberEntry = { did: string; key: string; add: string; lease: number }

export type StateSnapshot = {
  members: Array<MemberEntry>
  removed?: Array<MemberEntry>
  deny: Array<string>
}

export function isMemberEntry(value: unknown): value is MemberEntry {
  if (value == null || typeof value !== 'object' || Array.isArray(value)) {
    return false
  }
  const entry = value as Record<string, unknown>
  return (
    typeof entry.did === 'string' &&
    typeof entry.key === 'string' &&
    typeof entry.add === 'string' &&
    typeof entry.lease === 'number' &&
    Number.isSafeInteger(entry.lease) &&
    !Object.is(entry.lease, -0) &&
    entry.lease >= 0
  )
}

export type RotateEvent = EventCommon & {
  t: 'rot'
  k: Array<string>
  ka: Array<string>
  n: Array<string>
  kt: number
  nt: number
  a?: string
  m?: Array<MemberEntry>
  u?: Array<MemberEntry>
  d?: Array<string>
}

export type CreateRotateParams = CryptoOptions & {
  seed: Uint8Array
  profile: number
  did: string
  prior: EventCommon
  state?: KeyState
  snapshot: StateSnapshot
  seal?: string
}

export async function createRotate({
  seed,
  profile,
  did,
  prior,
  state,
  snapshot,
  seal,
  crypto,
}: CreateRotateParams): Promise<SignedEvent<RotateEvent>> {
  validateDenials(snapshot.deny)
  const priorDID = prior.t === 'icp' ? didFromInception(prior as InceptionEvent) : prior.i
  if (priorDID !== did) {
    throw new Error('createRotate: prior event does not belong to the supplied DID')
  }
  const digest = digestOf(prior)
  if (state === undefined && (snapshot.members.length || snapshot.removed?.length))
    throw new Error('createRotate: state is required to name members')
  if (state !== undefined && state.digest !== digest)
    throw new Error('createRotate: state does not match the prior event')
  snapshot = encodeMemberDocuments({
    snapshot,
    carried: state?.documents ?? new Map(),
    context: 'createRotate',
  })
  const gen = prior.g
  const seq = prior.s + 1
  const committed = (prior as { n?: unknown }).n
  if (!isKeyList(committed) || committed.length !== 1) {
    throw new Error('createRotate: prior event pre-commits no key or not exactly one key')
  }
  const keys = new DerivedKeys()
  try {
    const current = keys.derive({
      seed,
      path: authorityPath({ profile, gen, seq }),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    const next = keys.derive({
      seed,
      path: authorityPath({ profile, gen, seq: seq + 1 }),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    const agreement = keys.derive({
      seed,
      path: agreementPath({ profile, gen, seq }),
      alg: CONTROLLER_AGREEMENT_ALGORITHM,
    })

    const revealed = encodePublicKey({
      publicKey: current.publicKey,
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    if (digestOf(revealed) !== committed[0]) {
      throw ControllerErrors.create('CONTROLLER_KEY_MISMATCH', {
        message:
          `createRotate: the key at (gen ${gen}, seq ${seq}) is not the one the prior event ` +
          'pre-committed — the seed or profile does not match the commitment',
      })
    }

    const event: RotateEvent = {
      v: 1,
      t: 'rot',
      i: did,
      g: gen,
      s: seq,
      p: digest,
      crit: true,
      k: [encodePublicKey({ publicKey: current.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })],
      ka: [
        encodePublicKey({ publicKey: agreement.publicKey, alg: CONTROLLER_AGREEMENT_ALGORITHM }),
      ],
      n: [
        digestOf(encodePublicKey({ publicKey: next.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })),
      ],
      kt: 1,
      nt: 1,
      a: seal,
      m: cloneData(snapshot.members),
      u: snapshot.removed === undefined ? undefined : cloneData(snapshot.removed),
      d: [...snapshot.deny],
    }

    return {
      event,
      sigs: await signEvent(
        event,
        [{ alg: CONTROLLER_SIGNING_ALGORITHM, privateKey: current.privateKey }],
        {
          crypto,
        },
      ),
    }
  } finally {
    keys.wipe()
  }
}

function isPublishedRotate(event: RotateEvent): boolean {
  return (
    isKeyList(event.k) &&
    isKeyList(event.n) &&
    isEnforcedThreshold(event.kt, event.k) &&
    isEnforcedThreshold(event.nt, event.n) &&
    event.k.every(
      (value) =>
        tryDecodeKeyIn({ value, signing: CONTROLLER_SIGNING_ALGORITHMS, agreement: [] }) !==
        undefined,
    ) &&
    (event.a == null || typeof event.a === 'string') &&
    (event as { r?: unknown }).r === undefined
  )
}

export type VerifyRotateParams = {
  signed: SignedEvent<RotateEvent>
  prior: { digest: string; n: Array<string> }
} & CryptoOptions

export async function verifyRotate({
  prior,
  signed,
  ...options
}: VerifyRotateParams): Promise<boolean> {
  const { event, sigs } = signed
  if (event.t !== 'rot' || event.p !== prior.digest) {
    return false
  }
  if (!isPublishedRotate(event)) {
    return false
  }
  if (event.k.length !== prior.n.length) {
    return false
  }
  for (let i = 0; i < event.k.length; i++) {
    if (digestOf(event.k[i]) !== prior.n[i]) {
      return false
    }
  }
  if (!verifyAgreementKeys(event.ka)) {
    return false
  }
  return await verifySignatures({ ...options, event, sigs, keys: event.k })
}

export async function createReset({
  seed,
  profile,
  gen,
  snapshot,
  ...options
}: CreateResetParams): Promise<SignedEvent<RotateEvent>> {
  if (snapshot !== undefined) validateDenials(snapshot.deny)
  if (gen < 1) {
    throw new Error(`Reset: gen must be >= 1, got ${gen}`)
  }

  const keys = new DerivedKeys()
  try {
    const { event: inception, recovery } = inceptionMaterial({ seed, profile, keys })
    const did = didFromInception(inception)
    const current = keys.derive({
      seed,
      path: authorityPath({ profile, gen, seq: 0 }),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    const next = keys.derive({
      seed,
      path: authorityPath({ profile, gen, seq: 1 }),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    const agreement = keys.derive({
      seed,
      path: agreementPath({ profile, gen, seq: 0 }),
      alg: CONTROLLER_AGREEMENT_ALGORITHM,
    })

    const event: RotateEvent = {
      v: 1,
      t: 'rot',
      i: did,
      g: gen,
      s: 0,
      p: digestOf(inception),
      crit: true,
      k: [encodePublicKey({ publicKey: current.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })],
      ka: [
        encodePublicKey({ publicKey: agreement.publicKey, alg: CONTROLLER_AGREEMENT_ALGORITHM }),
      ],
      n: [
        digestOf(encodePublicKey({ publicKey: next.publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })),
      ],
      kt: 1,
      nt: 1,
    }
    if (snapshot == null || (snapshot.members.length === 0 && snapshot.deny.length === 0)) {
      event.d = []
    } else {
      event.m = cloneData(
        encodeMemberDocuments({
          snapshot: { members: snapshot.members, deny: snapshot.deny },
          carried: new Map(),
          context: 'createReset',
        }).members,
      )
      event.d = [...snapshot.deny]
    }

    return {
      event,
      sigs: await signEvent(
        event,
        [{ alg: CONTROLLER_SIGNING_ALGORITHM, privateKey: recovery.privateKey }],
        options,
      ),
      recoveryKey: encodePublicKey({
        publicKey: recovery.publicKey,
        alg: CONTROLLER_SIGNING_ALGORITHM,
      }),
    }
  } finally {
    keys.wipe()
  }
}

export type VerifyResetParams = {
  signed: SignedEvent<RotateEvent>
  inception: InceptionEvent
} & CryptoOptions

export async function verifyReset({
  inception,
  signed,
  ...options
}: VerifyResetParams): Promise<boolean> {
  const { event, sigs } = signed
  if (event.t !== 'rot' || event.p !== digestOf(inception) || event.s !== 0 || event.g < 1) {
    return false
  }
  if (!isPublishedRotate(event)) {
    return false
  }
  if (event.a !== undefined) {
    return false
  }
  const emptyDeny = isKeyList(event.d) && event.d.length === 0
  if (event.u !== undefined && (event.m == null || event.d == null)) return false
  if (event.m == null ? !emptyDeny : event.d == null) {
    return false
  }
  if (Array.isArray(event.m) && event.m.length === 0 && emptyDeny) {
    return false
  }
  if (!Array.isArray(sigs) || sigs.length !== 1) {
    return false
  }
  if (!verifyAgreementKeys(event.ka)) {
    return false
  }
  const revealed = signed.recoveryKey
  if (revealed == null || digestOf(revealed) !== inception.r) {
    return false
  }
  return await verifySignatures({ ...options, event, sigs, keys: [revealed] })
}

export const KEY_TARGET_PREFIX = '#'

export function keyTarget(key: string): string {
  return `${KEY_TARGET_PREFIX}${digestOf(key)}`
}

export function isKeyTarget(value: string): boolean {
  if (value.length !== 48 || !value.startsWith('#z')) return false
  try {
    const digest = value.slice(1)
    const bytes = decodeMultibase(digest)
    return (
      bytes.length === 34 &&
      bytes[0] === 0x12 &&
      bytes[1] === 0x20 &&
      encodeMultibase(bytes) === digest
    )
  } catch {
    return false
  }
}

function validateDenials(deny: Array<string>): void {
  if (
    Array.isArray(deny) &&
    deny.some(
      (target) => typeof target === 'string' && target.startsWith('#') && !isKeyTarget(target),
    )
  ) {
    throw new Error('malformed key denial')
  }
}
