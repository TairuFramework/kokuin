import { agreementAlgorithms, signatureAlgorithms } from '@kokuin/crypto'
import { concatBytes, equalBytes } from '@sozai/bytes'
import { LRUCache } from '@sozai/cache'
import { fromUTF, toB64U, toUTF } from '@sozai/codec'
import { CodedError } from '@sozai/error'
import { b64uToJSON, canonicalStringify } from '@sozai/json'
import { createValidator, type FromSchema, isType, type Schema } from '@sozai/schema'

import { UnresolvableIssuerError } from './did.js'
import { TokenErrors } from './error-registry.js'
import { isPeer4DID } from './identifiers.js'
import type { ResolvedAgreementKey, ResolvedSigningKey } from './method.js'
import { decodeMultibase, encodeMultibase, multihashSHA256, verifyMultihash } from './multibase.js'
import {
  DEFAULT_MAX_DOC_SIZE,
  getPeer4MaxEncodedDocLength,
  JSON_MULTICODEC,
  PEER4_MAX_HASH_ENCODED,
  PEER4_PREFIX,
} from './peer4-limits.js'
import { AGREEMENT_KEY_ALGORITHM, AUTHORITY_KEY_ALGORITHM, WRITE_KEY_ALGORITHM } from './policy.js'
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
    capabilityInvocation: { type: 'array', items: { type: 'string' } },
    capabilityDelegation: { type: 'array', items: { type: 'string' } },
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

export type Relationship = 'authentication' | 'assertionMethod' | 'keyAgreement'
export type MultiKeySet = {
  write: ResolvedSigningKey
  authority: ResolvedSigningKey
  agreement: ResolvedAgreementKey
}
export type MalformedDocumentDetail =
  | 'schema'
  | 'method-count'
  | 'duplicate-method'
  | 'method-type'
  | 'missing-method'
  | 'duplicate-relationship'
  | 'unknown-codec'
  | 'key-length'
  | Relationship
  | 'reused-write-key'

export class MalformedDocumentError extends CodedError {
  #detail: MalformedDocumentDetail

  constructor(detail: MalformedDocumentDetail, options?: ErrorOptions) {
    super(
      TokenErrors.params('MALFORMED_DOCUMENT', { ...options, message: detail, data: { detail } }),
    )
    this.name = 'MalformedDocumentError'
    this.#detail = detail
  }

  get detail(): MalformedDocumentDetail {
    return this.#detail
  }
}

type KeyMaterial = { alg: string; publicKey: Uint8Array; source: string; maxEncodedKey: number }
type DecodedKey = { material: KeyMaterial; encoded: string }
type ValidatedMultiKeyDocument = {
  keys: MultiKeySet
  writeEncoded: string
  authorityEncoded: string
}

export function validateMultiKeyDocument(doc: DIDDoc): MultiKeySet {
  return validatedMultiKeyDocument(doc).keys
}

/** @internal */
export function validatedMultiKeyDocument(doc: DIDDoc): ValidatedMultiKeyDocument {
  if (!validateDIDDoc(doc)) throw new MalformedDocumentError('schema')
  if (doc.verificationMethod.length !== 3) throw new MalformedDocumentError('method-count')
  const methods = new Map(doc.verificationMethod.map((method) => [method.id, method]))
  if (methods.size !== 3) throw new MalformedDocumentError('duplicate-method')
  const seen = new Set<string>()
  const encodedKeys = new Set<string>()
  for (const relationship of ['authentication', 'assertionMethod', 'keyAgreement'] as const) {
    const refs = doc[relationship]
    if (refs == null || refs.length !== 1 || refs[0] == null)
      throw new MalformedDocumentError(relationship)
    const method = methods.get(refs[0])
    if (method == null) throw new MalformedDocumentError('missing-method')
    if (seen.has(method.id) || encodedKeys.has(method.publicKeyMultibase)) {
      throw new MalformedDocumentError('duplicate-relationship')
    }
    seen.add(method.id)
    encodedKeys.add(method.publicKeyMultibase)
  }
  for (const relationship of ['capabilityInvocation', 'capabilityDelegation'] as const) {
    const ref = doc[relationship]?.[0]
    if (ref != null) {
      if (!methods.has(ref)) throw new MalformedDocumentError('missing-method')
      throw new MalformedDocumentError('duplicate-relationship')
    }
  }
  const strings = [...encodedKeys]
  const content = strings.every(
    (key) => typeof key === 'string' && key.length <= DEFAULT_MAX_DOC_SIZE,
  )
    ? canonicalStringify(strings)
    : undefined
  const known = content === undefined ? undefined : documentMemo.get(content)
  const decoded = new Map<string, DecodedKey>()
  for (const method of doc.verificationMethod) {
    if (method.type !== 'Multikey') throw new MalformedDocumentError('method-type')
    const encoded = method.publicKeyMultibase
    const key = known?.get(encoded) ?? decodeDocumentKey(encoded)
    if (method.publicKeyMultibase.length > key.maxEncodedKey)
      throw new MalformedDocumentError('key-length')
    decoded.set(method.id, { material: key, encoded: method.publicKeyMultibase })
  }
  function keyFor(relationship: Relationship): DecodedKey {
    const ref = doc[relationship]?.[0]
    const key = ref == null ? undefined : decoded.get(ref)
    if (key == null) throw new MalformedDocumentError(relationship)
    return key
  }
  const write = keyFor('authentication').material
  const authority = keyFor('assertionMethod').material
  const { material: agreement, encoded } = keyFor('keyAgreement')
  if (write.alg !== WRITE_KEY_ALGORITHM) throw new MalformedDocumentError('authentication')
  if (authority.alg !== AUTHORITY_KEY_ALGORITHM) throw new MalformedDocumentError('assertionMethod')
  if (agreement.alg !== AGREEMENT_KEY_ALGORITHM) throw new MalformedDocumentError('keyAgreement')
  if (equalBytes(write.publicKey, authority.publicKey.subarray(1952)))
    throw new MalformedDocumentError('reused-write-key')
  if (known === undefined && content !== undefined) {
    const materials = [write, authority, agreement]
    if (materials.every((key) => encodedKeys.has(key.source))) {
      documentMemo.set(content, new Map(materials.map((key) => [key.source, key])))
    }
  }
  return {
    writeEncoded: write.source,
    authorityEncoded: authority.source,
    keys: {
      write: { alg: WRITE_KEY_ALGORITHM, publicKey: write.publicKey.slice() },
      authority: { alg: AUTHORITY_KEY_ALGORITHM, publicKey: authority.publicKey.slice() },
      agreement: {
        alg: AGREEMENT_KEY_ALGORITHM,
        publicKey: agreement.publicKey.slice(),
        encoded,
      },
    },
  }
}

function decodeDocumentKey(encoded: string): KeyMaterial {
  let bytes: Uint8Array
  try {
    bytes = decodeMultibase(encoded)
  } catch (cause) {
    throw new MalformedDocumentError('key-length', { cause })
  }
  const signing = signatureAlgorithms.splitMulticodec(bytes)
  const agreementDescriptor = agreementAlgorithms.descriptors.find((descriptor) =>
    descriptor.multicodec.every((byte, index) => bytes[index] === byte),
  )
  const agreement =
    agreementDescriptor == null
      ? null
      : {
          descriptor: agreementDescriptor,
          publicKey: bytes.subarray(agreementDescriptor.multicodec.length),
        }
  const split = signing ?? agreement
  if (split == null) throw new MalformedDocumentError('unknown-codec')
  const length =
    signing != null ? signing.descriptor.didKeyLength : agreement?.descriptor.publicKeyLength
  if (split.publicKey.length !== length) {
    throw new MalformedDocumentError('key-length')
  }
  return {
    alg: split.descriptor.name,
    publicKey: new Uint8Array(split.publicKey),
    source: encoded,
    maxEncodedKey: split.descriptor.maxEncodedKey,
  }
}

const MIN_VERIFICATION_METHOD_BYTES = 40

export const PEER4_DECODE_MEMO_SIZE = 512

const documentMemo = new LRUCache<string, Map<string, KeyMaterial>>({
  maxEntries: PEER4_DECODE_MEMO_SIZE,
})
const encodeMemo = new LRUCache<string, { longForm: DIDString; shortForm: DIDString }>({
  maxEntries: PEER4_DECODE_MEMO_SIZE,
})

type Peer4DecodeMemoEntry = {
  canonicalVerified: boolean
  docJSON: string
  docByteSize: number
  shortForm: string
}

const peer4DecodeMemo = new LRUCache<string, Peer4DecodeMemoEntry>({
  maxEntries: PEER4_DECODE_MEMO_SIZE,
})

function rememberPeer4Decode(longForm: string, entry: Peer4DecodeMemoEntry): void {
  peer4DecodeMemo.set(longForm, entry)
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

export { isPeer4DID } from './identifiers.js'

export function getPeer4ShortForm(did: string): string {
  if (!isPeer4DID(did)) {
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid did:peer:4 identifier' })
  }
  const sep = did.indexOf(':', PEER4_PREFIX.length)
  return sep === -1 ? did : did.slice(0, sep)
}

function startsWithJsonCodec(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === JSON_MULTICODEC[0] && bytes[1] === JSON_MULTICODEC[1]
}

function decodeDocument(bytes: Uint8Array): unknown {
  try {
    return b64uToJSON<unknown>(toB64U(bytes))
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
    // biome-ignore lint/style/useErrorCause: The cause can hold text of the document.
    throw new Error('did:peer:4 doc is not valid JSON')
  }
}

export type DecodePeer4Params = { longForm: string } & DecodePeer4Options

export function decodePeer4({ longForm, ...options }: DecodePeer4Params): {
  longForm: string
  shortForm: string
  doc: DIDDoc
} {
  if (!isPeer4DID(longForm)) {
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid did:peer:4 identifier' })
  }
  const sep = longForm.indexOf(':', PEER4_PREFIX.length)
  if (sep === -1) {
    throw new Error('Expected did:peer:4 long form, got short form')
  }
  const hashEncoded = longForm.slice(PEER4_PREFIX.length, sep)
  const encodedDoc = longForm.slice(sep + 1)

  if (hashEncoded.length > PEER4_MAX_HASH_ENCODED) {
    throw new Error('did:peer:4 hash too large')
  }

  const maxSize = options.maxDocSize ?? DEFAULT_MAX_DOC_SIZE
  const maxEncoded = getPeer4MaxEncodedDocLength(maxSize)
  if (encodedDoc.length > maxEncoded) {
    throw new Error(`did:peer:4 encoded doc too large: ${encodedDoc.length} > ${maxEncoded}`)
  }

  const known = peer4DecodeMemo.get(longForm)
  if (known !== undefined) {
    if (known.docByteSize > maxSize) {
      throw new Error(`did:peer:4 doc too large: ${known.docByteSize} > ${maxSize}`)
    }
    // kigu-allow unchecked-input: the memo holds only text whose document passed the check below
    const doc: DIDDoc = JSON.parse(known.docJSON)
    return { longForm, shortForm: known.shortForm, doc }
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

  const doc = decodeDocument(docBytes)
  if (!validateDIDDoc(doc)) {
    throw new Error('did:peer:4 doc failed schema validation')
  }

  validateMultiKeyDocument(doc)
  const shortForm = `${PEER4_PREFIX}${hashEncoded}`
  rememberPeer4Decode(longForm, {
    canonicalVerified: false,
    docJSON: toUTF(docBytes),
    docByteSize: docBytes.length,
    shortForm,
  })
  return { longForm, shortForm, doc }
}

/** @internal */
export function clearPeer4DecodeMemo(): void {
  peer4DecodeMemo.clear()
  documentMemo.clear()
  encodeMemo.clear()
}

export function encodePeer4(doc: DIDDoc): {
  longForm: DIDString
  shortForm: DIDString
  doc: DIDDoc
} {
  if (!validateDIDDoc(doc)) {
    throw new Error('did:peer:4 doc failed schema validation')
  }
  assertDocWithinMaxSize(doc)
  const content = canonicalStringify(doc)
  const known = encodeMemo.get(content)
  if (known !== undefined) return { ...known, doc }
  const canonicalDocBytes = fromUTF(content)
  const taggedDoc = concatBytes([JSON_MULTICODEC, canonicalDocBytes])
  const encodedDoc = encodeMultibase(taggedDoc)
  const hashBytes = multihashSHA256(fromUTF(encodedDoc))
  const hash = encodeMultibase(hashBytes)
  const shortForm: DIDString = `${PEER4_PREFIX}${hash}`
  const longForm: DIDString = `${shortForm}:${encodedDoc}`
  encodeMemo.set(content, { longForm, shortForm })
  return { longForm, shortForm, doc }
}

export function validatePeer4LongForm(longForm: string): { shortForm: string; doc: DIDDoc } {
  try {
    const { shortForm, doc } = decodePeer4({ longForm })
    const entry = peer4DecodeMemo.get(longForm)
    if (entry?.canonicalVerified) return { shortForm, doc }

    const encoded = encodePeer4(doc)
    if (encoded.longForm !== longForm || encoded.shortForm !== shortForm) {
      throw new Error('Non-canonical did:peer:4 long form')
    }
    if (entry !== undefined) entry.canonicalVerified = true
    return { shortForm, doc }
  } catch (cause) {
    throw new UnresolvableIssuerError(
      cause instanceof Error ? cause.message : 'Invalid did:peer:4 long form',
      { cause },
    )
  }
}
