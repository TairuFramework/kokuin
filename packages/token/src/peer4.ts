import { concatBytes } from '@sozai/bytes'
import { fromUTF, toB64U, toUTF } from '@sozai/codec'
import { b64uToJSON, canonicalStringify } from '@sozai/json'
import { createValidator, type FromSchema, isType, type Schema } from '@sozai/schema'

import { UnresolvableIssuerError } from './did.js'
import { decodeMultibase, encodeMultibase, multihashSHA256, verifyMultihash } from './multibase.js'
import type { DIDString } from './types.js'

/** @internal */
export const verificationMethodSchema = {
  type: 'object',
  properties: {
    id: { type: 'string' },
    type: { type: 'string' },
    publicKeyMultibase: { type: 'string' },
  },
  required: ['id', 'type', 'publicKeyMultibase'],
  additionalProperties: true,
} as const satisfies Schema
/** @internal */
export type VerificationMethod = FromSchema<typeof verificationMethodSchema>

/** @internal */
export const didDocSchema = {
  type: 'object',
  properties: {
    '@context': {
      anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
    },
    verificationMethod: {
      type: 'array',
      items: verificationMethodSchema,
      minItems: 1,
    },
    authentication: { type: 'array', items: { type: 'string' } },
    keyAgreement: { type: 'array', items: { type: 'string' } },
    assertionMethod: { type: 'array', items: { type: 'string' } },
  },
  required: ['verificationMethod'],
  additionalProperties: true,
} as const satisfies Schema
/** @internal */
export type DIDDoc = FromSchema<typeof didDocSchema>

const didDocValidator = createValidator(didDocSchema)

export function validateDIDDoc(value: unknown): value is DIDDoc {
  return isType(didDocValidator, value)
}

const PEER4_PREFIX = 'did:peer:4'
const JSON_MULTICODEC = new Uint8Array([0x80, 0x04])

const DEFAULT_MAX_DOC_SIZE = 4 * 1024
const MIN_VERIFICATION_METHOD_BYTES = 40
const BASE58_EXPANSION = 1.3658
const MAX_HASH_ENCODED = 64

export const PEER4_DECODE_MEMO_SIZE = 512

type Peer4DecodeMemoEntry = {
  docJSON: string
  docByteSize: number
  shortForm: string
}

const peer4DecodeMemo = new Map<string, Peer4DecodeMemoEntry>()

function rememberPeer4Decode(longForm: string, entry: Peer4DecodeMemoEntry): void {
  peer4DecodeMemo.delete(longForm)
  peer4DecodeMemo.set(longForm, entry)
  while (peer4DecodeMemo.size > PEER4_DECODE_MEMO_SIZE) {
    const oldest = peer4DecodeMemo.keys().next().value
    if (oldest === undefined) break
    peer4DecodeMemo.delete(oldest)
  }
}

export type DecodePeer4Options = {
  maxDocSize?: number
}

export function assertDocWithinMaxSize(doc: DIDDoc, maxSize: number = DEFAULT_MAX_DOC_SIZE): void {
  const maxEntries = Math.ceil(maxSize / MIN_VERIFICATION_METHOD_BYTES)
  if (Array.isArray(doc.verificationMethod) && doc.verificationMethod.length > maxEntries) {
    throw new Error(
      `did:peer:4 resolver doc has too many verification methods: ${doc.verificationMethod.length} > ${maxEntries}`,
    )
  }
  const size = fromUTF(canonicalStringify(doc)).length
  if (size > maxSize) {
    throw new Error(`did:peer:4 resolver doc too large: ${size} > ${maxSize}`)
  }
}

export function isPeer4(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(`${PEER4_PREFIX}z`)
}

export function getPeer4ShortForm(did: string): string {
  if (!isPeer4(did)) {
    throw new Error('Invalid did:peer:4 identifier')
  }
  const sep = did.indexOf(':', PEER4_PREFIX.length)
  return sep === -1 ? did : did.slice(0, sep)
}

function startsWithJsonCodec(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === JSON_MULTICODEC[0] && bytes[1] === JSON_MULTICODEC[1]
}

export type DecodePeer4Params = { longForm: string } & DecodePeer4Options

export function decodePeer4({ longForm, ...options }: DecodePeer4Params): {
  longForm: string
  shortForm: string
  doc: DIDDoc
} {
  if (!isPeer4(longForm)) {
    throw new Error('Invalid did:peer:4 identifier')
  }
  const sep = longForm.indexOf(':', PEER4_PREFIX.length)
  if (sep === -1) {
    throw new Error('Expected did:peer:4 long form, got short form')
  }
  const hashEncoded = longForm.slice(PEER4_PREFIX.length, sep)
  const encodedDoc = longForm.slice(sep + 1)

  if (hashEncoded.length > MAX_HASH_ENCODED) {
    throw new Error('did:peer:4 hash too large')
  }

  const maxSize = options.maxDocSize ?? DEFAULT_MAX_DOC_SIZE
  const maxEncoded = Math.ceil((maxSize + JSON_MULTICODEC.length) * BASE58_EXPANSION) + 8
  if (encodedDoc.length > maxEncoded) {
    throw new Error(`did:peer:4 encoded doc too large: ${encodedDoc.length} > ${maxEncoded}`)
  }

  const known = peer4DecodeMemo.get(longForm)
  if (known !== undefined) {
    if (known.docByteSize > maxSize) {
      throw new Error(`did:peer:4 doc too large: ${known.docByteSize} > ${maxSize}`)
    }
    peer4DecodeMemo.delete(longForm)
    peer4DecodeMemo.set(longForm, known)
    return { longForm, shortForm: known.shortForm, doc: JSON.parse(known.docJSON) as DIDDoc }
  }

  const hashBytes = decodeMultibase(hashEncoded)
  if (!verifyMultihash({ multihash: hashBytes, bytes: fromUTF(encodedDoc) })) {
    throw new Error('did:peer:4 hash mismatch')
  }

  const taggedDoc = decodeMultibase(encodedDoc)
  if (!startsWithJsonCodec(taggedDoc)) {
    throw new Error('did:peer:4 doc missing JSON multicodec prefix')
  }
  const docBytes = taggedDoc.slice(JSON_MULTICODEC.length)
  if (docBytes.length > maxSize) {
    throw new Error(`did:peer:4 doc too large: ${docBytes.length} > ${maxSize}`)
  }

  const doc = b64uToJSON<unknown>(toB64U(docBytes))
  if (!validateDIDDoc(doc)) {
    throw new Error('did:peer:4 doc failed schema validation')
  }

  const shortForm = `${PEER4_PREFIX}${hashEncoded}`
  rememberPeer4Decode(longForm, {
    docJSON: toUTF(docBytes),
    docByteSize: docBytes.length,
    shortForm,
  })
  return { longForm, shortForm, doc }
}

/** @internal */
export function clearPeer4DecodeMemo(): void {
  peer4DecodeMemo.clear()
}

export function encodePeer4(doc: DIDDoc): {
  longForm: DIDString
  shortForm: DIDString
  doc: DIDDoc
} {
  if (!validateDIDDoc(doc)) {
    throw new Error('did:peer:4 doc failed schema validation')
  }
  const canonicalDocBytes = fromUTF(canonicalStringify(doc))
  const taggedDoc = concatBytes([JSON_MULTICODEC, canonicalDocBytes])
  const encodedDoc = encodeMultibase(taggedDoc)
  const hashBytes = multihashSHA256(fromUTF(encodedDoc))
  const hash = encodeMultibase(hashBytes)
  const shortForm: DIDString = `${PEER4_PREFIX}${hash}`
  const longForm: DIDString = `${shortForm}:${encodedDoc}`
  return { longForm, shortForm, doc }
}

export function validatePeer4LongForm(longForm: string): { shortForm: string; doc: DIDDoc } {
  try {
    const { shortForm, doc } = decodePeer4({ longForm })
    const encoded = encodePeer4(doc)
    if (encoded.longForm !== longForm || encoded.shortForm !== shortForm) {
      throw new Error('Non-canonical did:peer:4 long form')
    }
    return { shortForm, doc }
  } catch (cause) {
    const options = { cause }
    throw new UnresolvableIssuerError({
      message: cause instanceof Error ? cause.message : 'Invalid did:peer:4 long form',
      options,
    })
  }
}
