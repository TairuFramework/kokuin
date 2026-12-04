import { nobleCrypto } from '@kokuin/crypto'
import { type CryptoOptions, normalizeDID } from '@kokuin/token'
import { fromB64U, fromUTF, toB64U, toUTF } from '@sozai/codec'
import { canonicalStringify, isJSONValue } from '@sozai/json'

export type RecordClaimErrorParams = { message: string }

export type RecordClaim = {
  type: string
  id: string
  owner: string
  hlc: string
  payloadDigest: string | null
  deleted: boolean
  meta: Record<string, unknown>
}

export type SignedRecord = {
  type: string
  id: string
  owner: string
  hlc: string
  payload: Uint8Array | null
  opJWT: string
  opHash: string
}

export type RecordKey = { type: string; owner: string; id: string }

export type RecordSignerKeyParams = { issuer: string; opJWT: string }

export function recordSignerKey({ opJWT, issuer }: RecordSignerKeyParams): string | null {
  try {
    const header = JSON.parse(toUTF(fromB64U(opJWT.split('.')[0] as string))) as {
      kid?: unknown
    }
    return header.kid === undefined
      ? issuer
      : typeof header.kid === 'string'
        ? `${issuer}${header.kid}`
        : null
  } catch {
    return null
  }
}

export type RecordClaimDigestParams = { claim: RecordClaim } & CryptoOptions

export async function recordClaimDigest({
  claim,
  ...options
}: RecordClaimDigestParams): Promise<string> {
  const decisionHLC = typeof claim.meta.version === 'string' ? claim.meta.version : claim.hlc
  const bytes = canonicalRecordClaim({ ...claim, hlc: decisionHLC })
  return toB64U(await (options.crypto ?? nobleCrypto).blake3({ input: bytes, dkLen: 32 }))
}

export class RecordClaimError extends Error {
  constructor({ message }: RecordClaimErrorParams) {
    super(message)
    this.name = 'RecordClaimError'
  }
}

export const MAX_RECORD_ID_LENGTH = 1024

const CLAIM_KEYS = ['deleted', 'hlc', 'id', 'meta', 'owner', 'payloadDigest', 'type']

function isNormalizedDID(value: string): boolean {
  try {
    return normalizeDID(value) === value
  } catch {
    return false
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false
  }
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function containsNegativeZero(value: unknown): boolean {
  if (typeof value === 'number') {
    return Object.is(value, -0)
  }
  if (Array.isArray(value)) {
    return value.some(containsNegativeZero)
  }
  if (isPlainObject(value)) {
    return Object.values(value).some(containsNegativeZero)
  }
  return false
}

export function isRecordClaim(value: unknown): value is RecordClaim {
  if (!isPlainObject(value)) {
    return false
  }
  const keys = Object.keys(value).sort()
  if (keys.length !== CLAIM_KEYS.length || keys.some((key, index) => key !== CLAIM_KEYS[index])) {
    return false
  }
  const { type, id, owner, hlc, payloadDigest, deleted, meta } = value
  return (
    typeof type === 'string' &&
    typeof id === 'string' &&
    id.length <= MAX_RECORD_ID_LENGTH &&
    typeof owner === 'string' &&
    isNormalizedDID(owner) &&
    typeof hlc === 'string' &&
    typeof deleted === 'boolean' &&
    (deleted ? payloadDigest === null : typeof payloadDigest === 'string') &&
    isPlainObject(meta) &&
    isJSONValue(meta) &&
    !containsNegativeZero(meta)
  )
}

export function canonicalRecordClaim(claim: RecordClaim): Uint8Array {
  if (!isRecordClaim(claim)) {
    throw new RecordClaimError({ message: 'Record claim is malformed' })
  }
  return fromUTF(canonicalStringify(claim))
}

export type RecordPayloadDigestParams = { payload: Uint8Array | null } & CryptoOptions

export async function recordPayloadDigest({
  payload,
  ...options
}: RecordPayloadDigestParams): Promise<string | null> {
  return payload === null
    ? null
    : toB64U(
        await (options.crypto ?? nobleCrypto).blake3({
          input: new Uint8Array(payload),
          dkLen: 32,
        }),
      )
}

export type RecordPayloadMatchesParams = {
  record: SignedRecord
  claim: RecordClaim
} & CryptoOptions

export async function recordPayloadMatches({
  claim,
  record,
  ...options
}: RecordPayloadMatchesParams): Promise<boolean> {
  const expected = claim.payloadDigest
  return (await recordPayloadDigest({ ...options, payload: record.payload })) === expected
}

export function snapshotRecord(record: SignedRecord): SignedRecord {
  return { ...record, payload: record.payload === null ? null : new Uint8Array(record.payload) }
}
