import {
  blake3B64U,
  type CryptoProvider,
  nobleCrypto,
  type SignatureAlgorithmName,
} from '@kokuin/crypto'
import {
  AUTHORITY_KEY_ALGORITHM,
  type CryptoOptions,
  decodeSignedToken,
  findMethodResolver,
  isControllerDID,
  isDIDDocumentMissingError,
  isKeyDID,
  isPeer4DID,
  isVerifiedToken,
  type MethodRegistry,
  normalizeDID,
  type SignedPayload,
  type SigningIdentity,
  stringifyToken,
  type VerifiedToken,
  verifyToken,
  WRITE_KEY_ALGORITHM,
  type YieldOptions,
} from '@kokuin/token'
import { equalBytes } from '@sozai/bytes'
import { LRUCache } from '@sozai/cache'
import { fromB64U, toB64U, toUTF } from '@sozai/codec'
import { parse } from '@sozai/json'

import {
  captureMethods,
  guardedProvider,
  ProviderFailure,
  providerSource,
} from './provider-options.js'
import {
  canonicalRecordClaim,
  isRecordClaim,
  type RecordClaim,
  recordClaimDigest,
  type SignedRecord,
  snapshotRecord,
} from './record.js'

type HasRecordOpEnvelopeParams = {
  payload: Record<string, unknown>
  header: Record<string, unknown>
  opKind: string
}

export type RecordOpSigningErrorParams = { message: string }
export type SignRecordOpParams = {
  identity: Pick<SigningIdentity, 'id' | 'signToken'>
  claim: RecordClaim
  opKind: string
} & CryptoOptions &
  YieldOptions
export type VerifyRecordOpParams = {
  opJWT: string
  opKind: string
  methods?: MethodRegistry
} & CryptoOptions &
  YieldOptions
export type VerifySignedRecordParams = {
  record: SignedRecord
  opKind: string
  methods?: MethodRegistry
} & CryptoOptions &
  YieldOptions

export type VerifiedRecordOp = {
  issuer: string
  claim: RecordClaim
  opHash: string
  contentDigest: string
}

export const RECORD_OP_MEMO_SIZE = 1024

type OpMemoEntry = { iss: string; op: VerifiedRecordOp }

const opMemo = new LRUCache<string, OpMemoEntry>({ maxEntries: RECORD_OP_MEMO_SIZE })

function selfCertifying(iss: string, methods?: MethodRegistry): boolean {
  if (isPeer4DID(iss)) return true
  if (!isKeyDID(iss)) return false
  return methods == null || findMethodResolver({ registry: methods, did: iss }) === undefined
}

function freezeJSON(value: unknown): void {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freezeJSON(child)
    Object.freeze(value)
  }
}

function copyOp(op: VerifiedRecordOp): VerifiedRecordOp {
  const claim: RecordClaim = JSON.parse(JSON.stringify(op.claim))
  freezeJSON(claim)
  const contentDigest = op.contentDigest
  return Object.freeze({
    issuer: op.issuer,
    claim,
    opHash: op.opHash,
    get contentDigest() {
      return contentDigest
    },
  })
}

export class RecordOpSigningError extends Error {
  constructor({ message }: RecordOpSigningErrorParams) {
    super(message)
    this.name = 'RecordOpSigningError'
  }
}

async function digestParts(parts: Array<string>, options: CryptoOptions): Promise<string> {
  const framed = parts.map((part) => `${part.length}:${part}`).join('')
  return await blake3B64U({ input: framed, crypto: options.crypto })
}

function recordOpHash(opJWT: string, options: CryptoOptions): Promise<string> {
  return digestParts([opJWT], options)
}

function isCanonicalCompactToken(opJWT: string): boolean {
  const segments = opJWT.split('.')
  if (segments.length !== 3) {
    return false
  }
  try {
    return segments.every((segment) => toB64U(fromB64U(segment)) === segment)
  } catch {
    return false
  }
}

export const RECORD_OP_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = [
  WRITE_KEY_ALGORITHM,
  AUTHORITY_KEY_ALGORITHM,
]

function hasRecordOpEnvelope({ payload, header, opKind }: HasRecordOpEnvelopeParams): boolean {
  const { iss, kind, claim } = payload
  if (
    typeof iss !== 'string' ||
    typeof kind !== 'string' ||
    kind !== opKind ||
    typeof claim !== 'string'
  )
    return false
  const payloadKeys = Object.keys(payload).sort()
  if (
    payloadKeys.length !== 3 ||
    payloadKeys[0] !== 'claim' ||
    payloadKeys[1] !== 'iss' ||
    payloadKeys[2] !== 'kind'
  )
    return false
  const headerKeys = Object.keys(header).sort()
  const kid = header.kid
  return !(
    typeof header.alg !== 'string' ||
    header.alg !== (isControllerDID(iss) ? AUTHORITY_KEY_ALGORITHM : WRITE_KEY_ALGORITHM) ||
    header.typ !== 'JWT' ||
    (kid === undefined
      ? headerKeys.length !== 2 || headerKeys[0] !== 'alg' || headerKeys[1] !== 'typ'
      : typeof kid !== 'string' ||
        headerKeys.length !== 3 ||
        headerKeys[0] !== 'alg' ||
        headerKeys[1] !== 'kid' ||
        headerKeys[2] !== 'typ') ||
    (isKeyDID(iss) && kid !== undefined) ||
    ((isPeer4DID(iss) || isControllerDID(iss)) && kid === undefined) ||
    (isPeer4DID(iss) && normalizeDID(iss) !== iss)
  )
}

const signingQueues = new WeakMap<Pick<SigningIdentity, 'id' | 'signToken'>, Promise<unknown>>()

export async function signRecordOp({
  identity,
  claim,
  opKind,
  ...options
}: SignRecordOpParams): Promise<{ opJWT: string; opHash: string }> {
  const crypto = options.crypto ?? nobleCrypto
  const encodedClaim = toB64U(canonicalRecordClaim(claim))
  if (decodeClaim(encodedClaim) === null) {
    throw new RecordOpSigningError({ message: 'Record claim cannot be verified' })
  }
  const previous = signingQueues.get(identity) ?? Promise.resolve()
  const signing = previous.then(async () => {
    const signed = await identity.signToken({
      payload: { kind: opKind, claim: encodedClaim },
      embedLongForm: false,
      yield: options.yield,
    })
    const opJWT = stringifyToken(signed)
    const opHash = await recordOpHash(opJWT, { crypto })
    return { signed, opJWT, opHash }
  })
  signingQueues.set(
    identity,
    signing.catch(() => {}),
  )
  const { signed, opJWT, opHash } = await signing
  if (
    !isCanonicalCompactToken(opJWT) ||
    !hasRecordOpEnvelope({ payload: signed.payload, header: signed.header, opKind }) ||
    typeof signed.payload.iss !== 'string' ||
    normalizeDID(signed.payload.iss) !== normalizeDID(identity.id) ||
    signed.payload.claim !== encodedClaim
  ) {
    throw new RecordOpSigningError({
      message: 'Identity produced a record op envelope that cannot be verified',
    })
  }
  return { opJWT, opHash }
}

function decodeClaim(encoded: string): RecordClaim | null {
  let bytes: Uint8Array
  let parsed: unknown
  try {
    bytes = fromB64U(encoded)
    parsed = parse(toUTF(bytes))
  } catch {
    return null
  }
  if (!isRecordClaim(parsed)) {
    return null
  }
  return equalBytes(canonicalRecordClaim(parsed), bytes) ? parsed : null
}

export async function verifyRecordOp({
  opJWT,
  opKind,
  methods,
  ...options
}: VerifyRecordOpParams): Promise<VerifiedRecordOp | null> {
  if (!isCanonicalCompactToken(opJWT)) {
    return null
  }
  const crypto = options.crypto ?? nobleCrypto
  const capturedMethods = captureMethods(methods)
  const opHash = await recordOpHash(opJWT, { crypto })
  const memoKey = JSON.stringify([providerID(providerSource(crypto)), opKind, opHash])
  const known = opMemo.get(memoKey)
  if (known !== undefined && selfCertifying(known.iss, capturedMethods)) {
    return copyOp(known.op)
  }
  let verified: VerifiedToken<Record<string, unknown>>
  try {
    verified = await verifyToken<Record<string, unknown>>({
      keyPurpose: isControllerDID(decodeSignedToken(opJWT).payload.iss) ? 'authority' : 'write',
      token: opJWT,
      methods: capturedMethods,
      crypto: guardedProvider(crypto),
      yield: options.yield,
    })
  } catch (error) {
    if (isDIDDocumentMissingError(error)) throw error
    if (error instanceof ProviderFailure) throw error.cause
    return null
  }
  if (!isVerifiedToken<SignedPayload & Record<string, unknown>>(verified)) {
    return null
  }
  if (!hasRecordOpEnvelope({ payload: verified.payload, header: verified.header, opKind }))
    return null
  const { iss, claim } = verified.payload
  if (typeof iss !== 'string' || typeof claim !== 'string') return null
  const decoded = decodeClaim(claim)
  if (decoded === null) {
    return null
  }
  const contentDigest = await recordClaimDigest({ claim: decoded, crypto })
  const op = copyOp({ issuer: normalizeDID(iss), claim: decoded, opHash, contentDigest })
  if (selfCertifying(iss, capturedMethods)) {
    opMemo.set(memoKey, { iss, op: copyOp(op) })
  }
  return op
}

export async function verifySignedRecord({
  record,
  opKind,
  methods,
  ...options
}: VerifySignedRecordParams): Promise<VerifiedRecordOp | null> {
  const owned = snapshotRecord(record)
  return bindRecord(
    owned,
    await verifyRecordOp({
      ...options,
      opJWT: owned.opJWT,
      opKind,
      methods,
    }),
  )
}

function bindRecord(
  record: SignedRecord,
  verified: VerifiedRecordOp | null,
): VerifiedRecordOp | null {
  if (verified === null) {
    return null
  }
  const { claim, opHash } = verified
  if (
    claim.type !== record.type ||
    claim.id !== record.id ||
    claim.owner !== record.owner ||
    claim.hlc !== record.hlc ||
    opHash !== record.opHash
  ) {
    return null
  }
  return verified
}

export type CreateRecordVerifierParams = {
  opKind: string
  methods?: MethodRegistry
} & CryptoOptions &
  YieldOptions

export function createRecordVerifier({
  methods,
  opKind,
  ...options
}: CreateRecordVerifierParams): (record: SignedRecord) => Promise<VerifiedRecordOp | null> {
  const captured = { crypto: options.crypto ?? nobleCrypto, yield: options.yield }
  const capturedMethods = captureMethods(methods)
  const ops = new Map<string, Promise<VerifiedRecordOp | null>>()
  return async (input) => {
    const record = snapshotRecord(input)
    let pending = ops.get(record.opJWT)
    if (pending === undefined) {
      pending = verifyRecordOp({
        ...captured,
        opJWT: record.opJWT,
        opKind,
        methods: capturedMethods,
      })
      const token = record.opJWT
      pending = pending.then(
        (op) => {
          if (op === null) ops.delete(token)
          return op
        },
        (error) => {
          ops.delete(token)
          throw error
        },
      )
      ops.set(record.opJWT, pending)
    }
    const op = await pending
    return bindRecord(record, op === null ? null : copyOp(op))
  }
}

const providerIDs = new WeakMap<CryptoProvider, number>()
let nextProviderID = 0
function providerID(crypto: CryptoProvider): number {
  let id = providerIDs.get(crypto)
  if (id === undefined) {
    id = ++nextProviderID
    providerIDs.set(crypto, id)
  }
  return id
}
