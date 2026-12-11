import {
  nobleCrypto,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  type SignItem,
  type VerifyItem,
} from '@kokuin/crypto'
import { type CryptoOptions, type DIDString, decodeMultibase, encodeMultibase } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { base64urlnopad } from '@scure/base'
import { equalBytes } from '@sozai/bytes'

import { canonicalBytes, digestOf, isCanonicalizable } from './canonical.js'
import { cloneData } from './clone-data.js'
import {
  agreementPath,
  authorityPath,
  type DerivedKeyPair,
  deriveKeyMaterial,
  deriveKeyPair,
  recoveryPath,
} from './derivation.js'
import type { EpochEventCommon } from './epoch-events.js'
import { encodeKey, tryDecodeKeyIn } from './keys.js'
import { CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS } from './policy.js'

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

export const DID_PREFIX = 'did:kokuin:'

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
  for (const [index, { alg, privateKey }] of keys.entries()) {
    let batch = batches.get(alg)
    if (batch === undefined) {
      batch = { items: [], indices: [] }
      batches.set(alg, batch)
    }
    batch.items.push({ privateKey: privateKey.slice(), message: bytes })
    batch.indices.push(index)
  }
  const signatures: Array<string> = new Array(keys.length)
  for (const [alg, { items, indices }] of batches) {
    const signed = await (options.crypto ?? nobleCrypto).signBatch({ alg, items })
    if (signed.length !== items.length) {
      throw new Error(
        `Signing provider returned ${signed.length} signatures for ${items.length} ${alg} keys`,
      )
    }
    for (const [index, position] of indices.entries()) {
      const signature = signed[index]
      if (signature === undefined) {
        throw new Error(`Signing provider omitted signature ${index} for ${alg}`)
      }
      signatures[position] = base64urlnopad.encode(signature)
    }
  }
  return signatures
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
      items.push({
        alg: key.alg,
        signature: base64urlnopad.decode(sig),
        message: bytes,
        publicKey: key.publicKey,
      })
    } catch {
      return false
    }
  }
  const crypto = options.crypto ?? nobleCrypto
  for (let index = 0; index < items.length; index += 4) {
    if (!(await crypto.verifyBatch(items.slice(index, index + 4))).every(Boolean)) {
      return false
    }
  }
  return true
}

export type CreateInceptionParams = { seed: Uint8Array; profile: number } & CryptoOptions

export async function createInception({
  profile,
  seed,
  ...options
}: CreateInceptionParams): Promise<SignedEvent<InceptionEvent>> {
  const { event, current } = inceptionMaterial({ seed, profile })
  return {
    event,
    sigs: await signEvent(
      event,
      [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }],
      options,
    ),
  }
}

export type InceptionMaterial = {
  event: InceptionEvent
  current: DerivedKeyPair
  recovery: DerivedKeyPair
  agreement: DerivedKeyPair
}

export function inceptionMaterial({ seed, profile }: DidForParams): InceptionMaterial {
  const current = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const recovery = deriveKeyPair({ seed, path: recoveryPath(profile), alg: 'ML-DSA-65-Ed25519' })
  const next = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })

  const event: InceptionEvent = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [encodeKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [digestOf(encodeKey({ publicKey: next.publicKey, alg: 'ML-DSA-65-Ed25519' }))],
    kt: 1,
    nt: 1,
    r: digestOf(encodeKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
  }
  return { event, current, recovery, agreement }
}

export function didFromInception(event: InceptionEvent): DIDString {
  return `${DID_PREFIX}${digestOf(event)}`
}

export type DidForParams = { seed: Uint8Array; profile: number }

export function didFor({ profile, seed }: DidForParams): DIDString {
  return didFromInception(inceptionMaterial({ seed, profile }).event)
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
  snapshot: StateSnapshot
  seal?: string
}

export async function createRotate({
  seed,
  profile,
  did,
  prior,
  snapshot,
  seal,
  crypto,
}: CreateRotateParams): Promise<SignedEvent<RotateEvent>> {
  validateDenials(snapshot.deny)
  const gen = prior.g
  const seq = prior.s + 1
  const commitment = (prior as { n?: unknown }).n
  const committed = isKeyList(commitment) && commitment.length > 0 ? commitment : undefined
  const priorKey = tryDecodeKeyIn({
    value: (prior as { k?: Array<string> }).k?.[0] ?? '',
    signing: CONTROLLER_SIGNING_ALGORITHMS,
    agreement: [],
  })
  const priorMaterial = deriveKeyMaterial({
    seed,
    path: authorityPath({ profile, gen: prior.g, seq: prior.s }),
    alg: 'ML-DSA-65-Ed25519',
  })
  // Check the classical half without generating another composite public key.
  const root =
    priorKey !== undefined &&
    equalBytes(ed25519.getPublicKey(priorMaterial.subarray(32)), priorKey.publicKey.subarray(1952))
  if (root && committed == null) {
    throw new Error('createRotate: prior event pre-commits no key, so there is nothing to reveal')
  }
  const current = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const next = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq: seq + 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen, seq }),
    alg: 'X-Wing',
  })

  if (root && committed != null) {
    const revealed = encodeKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })
    if (committed.length !== 1 || digestOf(revealed) !== committed[0]) {
      throw new Error(
        `createRotate: the key at (gen ${gen}, seq ${seq}) is not the one the prior event ` +
          'pre-committed — the prior is not an event of this log',
      )
    }
  }

  const event: RotateEvent = {
    v: 1,
    t: 'rot',
    i: did,
    g: gen,
    s: seq,
    p: digestOf(prior),
    crit: true,
    k: [encodeKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [digestOf(encodeKey({ publicKey: next.publicKey, alg: 'ML-DSA-65-Ed25519' }))],
    kt: 1,
    nt: 1,
    a: seal,
    m: cloneData(snapshot.members),
    u: snapshot.removed === undefined ? undefined : cloneData(snapshot.removed),
    d: [...snapshot.deny],
  }

  return {
    event,
    sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }], {
      crypto,
    }),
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

  const { event: inception, recovery } = inceptionMaterial({ seed, profile })
  const did = didFromInception(inception)
  const current = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const next = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen, seq: 0 }),
    alg: 'X-Wing',
  })

  const event: RotateEvent = {
    v: 1,
    t: 'rot',
    i: did,
    g: gen,
    s: 0,
    p: digestOf(inception),
    crit: true,
    k: [encodeKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [digestOf(encodeKey({ publicKey: next.publicKey, alg: 'ML-DSA-65-Ed25519' }))],
    kt: 1,
    nt: 1,
  }
  if (snapshot == null || (snapshot.members.length === 0 && snapshot.deny.length === 0)) {
    event.d = []
  } else {
    event.m = cloneData(snapshot.members)
    event.d = [...snapshot.deny]
  }

  return {
    event,
    sigs: await signEvent(
      event,
      [{ alg: 'ML-DSA-65-Ed25519', privateKey: recovery.privateKey }],
      options,
    ),
    recoveryKey: encodeKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' }),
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
