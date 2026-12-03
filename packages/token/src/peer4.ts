import { concatBytes } from '@sozai/bytes'
import { fromUTF, toB64U, toUTF } from '@sozai/codec'
import { b64uToJSON, canonicalStringify } from '@sozai/json'
import { createValidator, type FromSchema, isType, type Schema } from '@sozai/schema'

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

/**
 * Validate that an unknown value conforms to the DID document schema used inside did:peer:4.
 */
export function validateDIDDoc(value: unknown): value is DIDDoc {
  return isType(didDocValidator, value)
}

const PEER4_PREFIX = 'did:peer:4'
const JSON_MULTICODEC = new Uint8Array([0x80, 0x04])

const DEFAULT_MAX_DOC_SIZE = 4 * 1024
// The smallest legal verificationMethod entry — {"id":"","type":"","publicKeyMultibase":""} at 43
// bytes plus an array separator — serializes to 44. Undercounting here only widens the cap, so the
// O(1) guard below can never reject a doc the full byte measure would have accepted.
const MIN_VERIFICATION_METHOD_BYTES = 40
// base58 expands bytes to characters by log(256) / log(58).
const BASE58_EXPANSION = 1.3658
// A SHA-256 multihash is 34 bytes: 47 base58 characters plus the multibase 'z'.
const MAX_HASH_ENCODED = 64

/** Maximum number of successful long-form decodes kept in the LRU. */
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
  /** Maximum allowed size of the canonical doc bytes. Default 4 KiB. */
  maxDocSize?: number
}

/**
 * Throw if a DID document's canonical serialization exceeds `maxSize` bytes.
 * Used to bound a resolver-returned doc before it reaches the O(n^2) base58 encode.
 *
 * The entry-count check runs first and is O(1): `canonicalStringify` below is linear in the
 * document, so an attacker-supplied `verificationMethod` array with millions of entries would
 * otherwise cost linear time before it could be measured and rejected.
 */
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

/**
 * Check whether a value is a did:peer:4 identifier (either form).
 */
export function isPeer4(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(`${PEER4_PREFIX}z`)
}

/**
 * Extract the short form from either a short or long did:peer:4 string.
 */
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

/**
 * Decode a did:peer:4 long form into its DID document.
 * Verifies the embedded hash against the encoded doc; throws on mismatch.
 */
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

  // Both segments feed an O(n^2) base58 decode, so bound them before decoding.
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

  // The doc is attacker-chosen and its hash binds only its bytes, not its shape, so parse it with
  // the `@sozai/json` nesting bound (128) like every other untrusted JSON here. `b64uToJSON` is the
  // codec's entry to that parser: strict UTF-8, then `parse` with default options.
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

/**
 * Encode a DID document as a did:peer:4 identifier.
 * Returns both the long form (self-contained, doc embedded) and short form (hash only).
 */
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
