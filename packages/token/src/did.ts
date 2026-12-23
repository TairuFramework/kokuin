import {
  isHybridSigningAlg,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { base58 } from '@scure/base'
import { concatBytes } from '@sozai/bytes'
import { CodedError } from '@sozai/error'

import type { DIDResolver } from './cache.js'
import { TokenErrors } from './error-registry.js'
import { isControllerDID, isKeyDID, isShortPeer4DID, KEY_DID_PREFIX } from './identifiers.js'
import { assertSigningKeyPurpose, type SigningKeyPurpose } from './key-purpose.js'
import { findMethodResolver, type MethodRegistry, type ResolvedSigningKey } from './method.js'
import { decodeMultibase } from './multibase.js'
import type { DIDDoc, VerificationMethod } from './peer4.js'
import {
  assertDocWithinMaxSize,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4DID,
  type Relationship,
  validatedMultiKeyDocument,
  validateMultiKeyDocument,
  validatePeer4LongForm,
} from './peer4.js'
import { DID_SIGNING_ALGORITHMS, type DIDSigningAlgorithm, didSigningAlgorithms } from './policy.js'
import { encodePublicKey } from './public-key.js'
import type { DIDString } from './types.js'

const MISSING_DOCUMENT = Symbol('missing document')

export type UnresolvableIssuerErrorParams = {
  message: string
  options?: ErrorOptions
  reason?: 'ISSUER_UNRESOLVABLE' | 'ISSUER_RESOLUTION_FAILED'
  [MISSING_DOCUMENT]?: string
}
export type IssuerKeyNotFoundErrorParams = { message: string; options?: ErrorOptions }

export type KeyRelationshipErrorParams = {
  kid: string | undefined
  keyPurpose: SigningKeyPurpose
  relationship: Relationship
}

export class KeyRelationshipError extends CodedError {
  kid: string | undefined
  keyPurpose: SigningKeyPurpose
  relationship: Relationship

  constructor({ kid, keyPurpose, relationship }: KeyRelationshipErrorParams) {
    super(
      TokenErrors.params('KEY_RELATIONSHIP_MISMATCH', {
        message: `resolveIssuer: kid ${kid} is not an ${relationship} method`,
      }),
    )
    this.name = 'KeyRelationshipError'
    this.kid = kid
    this.keyPurpose = keyPurpose
    this.relationship = relationship
  }
}

export const CODECS = Object.fromEntries(
  SIGNATURE_ALGORITHM_DESCRIPTORS.map(({ name, multicodec }) => [name, multicodec]),
) as Record<SignatureAlgorithmName, Uint8Array> & Record<DIDSigningAlgorithm, Uint8Array>

const PREFIX = `${KEY_DID_PREFIX}z`

export function getAlgorithmAndPublicKey(
  bytes: Uint8Array,
): [SignatureAlgorithmName, Uint8Array] | null {
  const split = didSigningAlgorithms.splitMulticodec(bytes)
  return split == null ? null : [split.descriptor.name, new Uint8Array(split.publicKey)]
}

/** @internal */
export type GetDIDParams = { codec: Uint8Array; publicKey: Uint8Array }

export function getDID({ publicKey, codec }: GetDIDParams): DIDString {
  const bytes = concatBytes([codec, publicKey])
  return `${PREFIX}${base58.encode(bytes)}`
}

export function getSignatureInfo(did: string): [SignatureAlgorithmName, Uint8Array] {
  const { alg, publicKey } = readDIDKey({ did })
  return [alg, publicKey]
}

export type GetDIDForKeyParams = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  algorithms?: SignatureAlgorithms
}

export function getDIDForKey({
  alg,
  publicKey,
  algorithms = didSigningAlgorithms,
}: GetDIDForKeyParams): DIDString {
  if (!DID_SIGNING_ALGORITHMS.includes(alg))
    throw TokenErrors.create('INVALID_DID', { message: 'Unsupported DID signature codec' })
  const descriptor = didSigningAlgorithms.get(alg)
  if (algorithms.get(alg) == null)
    throw TokenErrors.create('INVALID_DID', { message: 'Unsupported DID signature codec' })
  if (descriptor == null)
    throw TokenErrors.create('INVALID_DID', { message: 'Unsupported DID signature codec' })
  return `${KEY_DID_PREFIX}${encodePublicKey({ alg, publicKey })}`
}

export type ReadDIDKeyParams = { did: string; algorithms?: SignatureAlgorithms }

export function readDIDKey({
  did,
  algorithms = didSigningAlgorithms,
}: ReadDIDKeyParams): ResolvedSigningKey {
  if (!isKeyDID(did) || did[KEY_DID_PREFIX.length] !== 'z')
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid DID format' })
  const encoded = did.slice(PREFIX.length)
  if (encoded.length > Math.min(algorithms.maxEncodedKey, didSigningAlgorithms.maxEncodedKey))
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid DID format: key too large' })
  const split = didSigningAlgorithms.splitMulticodec(base58.decode(encoded))
  if (split == null)
    throw TokenErrors.create('INVALID_DID', { message: 'Unsupported DID signature codec' })
  const supplied = algorithms.get(split.descriptor.name)
  if (supplied == null)
    throw TokenErrors.create('INVALID_DID', { message: 'Unsupported DID signature codec' })
  if (encoded.length > Math.min(split.descriptor.maxEncodedKey, supplied.maxEncodedKey))
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid DID format: key too large' })
  if (split.publicKey.length !== split.descriptor.didKeyLength)
    throw TokenErrors.create('INVALID_DID', { message: 'Invalid public key size' })
  return { alg: split.descriptor.name, publicKey: new Uint8Array(split.publicKey) }
}

const DID_DOCUMENT_MISSING_BRAND = '@kokuin/token/DIDDocumentMissingError'

const UNRESOLVABLE_ISSUER_BRAND = '@kokuin/token/UnresolvableIssuerError'

export class UnresolvableIssuerError extends CodedError {
  static get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  constructor(message?: string | UnresolvableIssuerErrorParams, options?: ErrorOptions) {
    const params: UnresolvableIssuerErrorParams =
      typeof message === 'object' ? message : { message: message ?? '' }
    const source = options ?? params.options
    const shortForm = params[MISSING_DOCUMENT]
    const reason =
      shortForm != null
        ? 'DID_DOCUMENT_MISSING'
        : (params.reason ??
          (source?.cause != null ? 'ISSUER_RESOLUTION_FAILED' : 'ISSUER_UNRESOLVABLE'))
    super(
      TokenErrors.params(reason, {
        message: params.message,
        ...(source && 'cause' in source ? { cause: source.cause } : {}),
        data: shortForm == null ? undefined : { shortForm },
      }),
    )
    this.name = 'UnresolvableIssuerError'
  }
}

export function isUnresolvableIssuerError(value: unknown): value is UnresolvableIssuerError {
  return (
    value instanceof Error &&
    ((value as { brand?: unknown }).brand === UNRESOLVABLE_ISSUER_BRAND ||
      isDIDDocumentMissingError(value))
  )
}

export class DIDDocumentMissingError extends UnresolvableIssuerError {
  #shortForm: string

  static get brand(): string {
    return DID_DOCUMENT_MISSING_BRAND
  }

  get brand(): string {
    return DID_DOCUMENT_MISSING_BRAND
  }

  get shortForm(): string {
    return this.#shortForm
  }

  constructor(shortForm: string, options?: ErrorOptions) {
    super({
      message: `DID document missing: ${shortForm}`,
      options,
      [MISSING_DOCUMENT]: shortForm,
    })
    this.name = 'DIDDocumentMissingError'
    this.#shortForm = shortForm
  }
}

export function isDIDDocumentMissingError(value: unknown): value is DIDDocumentMissingError {
  return (
    value instanceof Error && (value as { brand?: unknown }).brand === DID_DOCUMENT_MISSING_BRAND
  )
}

const ISSUER_KEY_NOT_FOUND_BRAND = '@kokuin/token/IssuerKeyNotFoundError'

export class IssuerKeyNotFoundError extends CodedError {
  static get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  constructor({ message, options }: IssuerKeyNotFoundErrorParams) {
    super(
      TokenErrors.params('ISSUER_KEY_NOT_FOUND', {
        message,
        ...(options && 'cause' in options ? { cause: options.cause } : {}),
      }),
    )
    this.name = 'IssuerKeyNotFoundError'
  }
}

export function isIssuerKeyNotFoundError(value: unknown): value is IssuerKeyNotFoundError {
  return (
    value instanceof Error && (value as { brand?: unknown }).brand === ISSUER_KEY_NOT_FOUND_BRAND
  )
}

export type ResolveIssuerHeader = { kid?: string; alg?: string; keyPurpose: SigningKeyPurpose }

export type ResolveIssuerWithDocResult = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  peer4Doc?: { shortForm: string; doc: DIDDoc }
}

export type ResolveIssuerMode = { historic?: boolean }

export type ResolveIssuerParams = {
  iss: string
  keyPurpose: SigningKeyPurpose
  algorithms?: SignatureAlgorithms
  header?: Omit<ResolveIssuerHeader, 'keyPurpose'>
  resolver?: DIDResolver
  methods?: MethodRegistry
  historic?: boolean
}

export async function resolveIssuerWithDoc({
  iss,
  keyPurpose,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<ResolveIssuerWithDocResult> {
  assertSigningKeyPurpose(keyPurpose)
  const resolutionHeader = { ...header, keyPurpose }
  if (keyPurpose === 'write' && isControllerDID(iss)) throw new Error('Controller has no write key')
  if (isPeer4DID(iss) && !isShortPeer4DID(iss)) {
    const { shortForm, doc } = validatePeer4LongForm(iss)
    const [alg, publicKey] = resolveKidOrAuth(doc, {
      kid: resolutionHeader.kid,
      alg: resolutionHeader.alg,
      keyPurpose,
      algorithms,
    })
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  if (isKeyDID(iss)) {
    if (keyPurpose !== 'write')
      throw new Error('Authority payload requires a did:peer:4 or controller issuer')
    return readDIDKey({ did: iss, algorithms })
  }

  if (methods != null) {
    const methodResolver = findMethodResolver({ registry: methods, did: iss })
    if (methodResolver != null) {
      if (historic && methodResolver.resolveHistoric == null) {
        throw new UnresolvableIssuerError({
          message: `DID method ${methodResolver.method} cannot resolve historic keys: ${iss}`,
        })
      }
      let resolved: ResolvedSigningKey
      try {
        resolved =
          historic && methodResolver.resolveHistoric != null
            ? await methodResolver.resolveHistoric({ did: iss, header: resolutionHeader })
            : await methodResolver.resolve({ did: iss, header: resolutionHeader })
      } catch (cause) {
        if (
          cause instanceof KeyRelationshipError ||
          isIssuerKeyNotFoundError(cause) ||
          isDIDDocumentMissingError(cause)
        ) {
          throw cause
        }
        // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
        throw new UnresolvableIssuerError({
          message: cause instanceof Error ? cause.message : `Unknown DID: ${iss}`,
          options: { cause },
        })
      }
      if (isControllerDID(iss) && !isHybridSigningAlg(resolved.alg, algorithms))
        throw new Error('Authority payload requires a composite signature')
      return { alg: resolved.alg, publicKey: resolved.publicKey }
    }
  }

  if (isPeer4DID(iss)) {
    const shortForm = getPeer4ShortForm(iss)

    if (resolver == null) {
      throw new UnresolvableIssuerError({ message: `Unknown DID: ${shortForm}` })
    }
    let doc: DIDDoc | undefined
    try {
      doc = await resolver(shortForm)
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    if (doc == null) {
      throw new DIDDocumentMissingError(shortForm)
    }
    try {
      assertDocWithinMaxSize(doc)
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: cause instanceof Error ? cause.message : `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    let expected: string
    try {
      expected = encodePeer4(doc).shortForm
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: cause instanceof Error ? cause.message : `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    if (expected !== shortForm) {
      throw new UnresolvableIssuerError({ message: 'DIDResolver: short form/doc hash mismatch' })
    }
    const [alg, publicKey] = resolveKidOrAuth(doc, {
      kid: resolutionHeader.kid,
      alg: resolutionHeader.alg,
      keyPurpose,
      algorithms,
    })
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  throw new UnresolvableIssuerError({ message: `Unknown DID: ${iss}` })
}

export async function resolveIssuer({
  iss,
  keyPurpose,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<[SignatureAlgorithmName, Uint8Array]> {
  const { alg, publicKey } = await resolveIssuerWithDoc({
    iss,
    keyPurpose,
    header,
    resolver,
    methods,
    historic,
    algorithms,
  })
  return [alg, publicKey]
}

export type ResolveKidOrAuthParams = {
  kid?: string
  keyPurpose: SigningKeyPurpose
  alg?: string
  algorithms?: SignatureAlgorithms
}

export function resolveKidOrAuth(
  doc: DIDDoc,
  { kid, keyPurpose, alg: headerAlg, algorithms = signatureAlgorithms }: ResolveKidOrAuthParams,
): [SignatureAlgorithmName, Uint8Array] {
  assertSigningKeyPurpose(keyPurpose)
  const peer = validatedMultiKeyDocument(doc)

  const relationship = keyPurpose === 'write' ? 'authentication' : 'assertionMethod'
  if (kid != null && !doc.verificationMethod.some((method) => method.id === kid))
    throw TokenErrors.create('KEY_NOT_FOUND', { message: `KidNotFound: ${kid}` })
  const fragment = kid ?? doc[relationship]?.[0]
  if (fragment == null || !doc[relationship]?.includes(fragment)) {
    throw new KeyRelationshipError({ kid: fragment, keyPurpose, relationship })
  }
  const resolved = resolveKidFromDoc({
    doc,
    kid: fragment,
    algorithms,
    key: keyPurpose === 'write' ? peer.keys.write : peer.keys.authority,
    encoded: keyPurpose === 'write' ? peer.writeEncoded : peer.authorityEncoded,
  })
  if (headerAlg != null && headerAlg !== resolved[0]) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token: header algorithm does not match issuer key',
    })
  }
  return resolved
}

type ResolveKidParams = {
  doc: DIDDoc
  kid: string
  algorithms: SignatureAlgorithms
  key: ResolvedSigningKey
  encoded: string
}

function resolveKidFromDoc({
  doc,
  kid,
  algorithms,
  key,
  encoded,
}: ResolveKidParams): [SignatureAlgorithmName, Uint8Array] {
  const method = (doc.verificationMethod as Array<VerificationMethod>).find((m) => m.id === kid)
  if (method == null) {
    throw TokenErrors.create('KEY_NOT_FOUND', { message: `KidNotFound: ${kid}` })
  }
  if (method.publicKeyMultibase.length > algorithms.maxEncodedKey) {
    throw new Error('Invalid verification method: key too large')
  }
  const value = method.publicKeyMultibase
  const split =
    algorithms === signatureAlgorithms && value === encoded && typeof value === 'string'
      ? { descriptor: algorithms.get(key.alg), publicKey: key.publicKey }
      : algorithms.splitMulticodec(decodeMultibase(value))
  if (split?.descriptor == null) {
    throw new Error('Unsupported verification method codec')
  }
  if (method.publicKeyMultibase.length > split.descriptor.maxEncodedKey) {
    throw new Error('Invalid verification method: key too large')
  }
  return [split.descriptor.name, new Uint8Array(split.publicKey)]
}

export function normalizeDID(did: string): string {
  return isPeer4DID(did) ? getPeer4ShortForm(did) : did
}

export type AgreementKey = { alg: string; publicKey: Uint8Array; encoded: string }

export function getAgreementKey(doc: DIDDoc): AgreementKey {
  return validateMultiKeyDocument(doc).agreement
}

export type SigningKeysOfParams = { did: string; relationship: Relationship }

export function signingKeysOf({
  did,
  relationship,
}: SigningKeysOfParams): Array<ResolvedSigningKey> | null {
  if (isKeyDID(did)) {
    return relationship === 'authentication' ? [readDIDKey({ did })] : null
  }
  if (!isPeer4DID(did) || isShortPeer4DID(did)) return null
  const { doc } = validatePeer4LongForm(did)
  const keys = validateMultiKeyDocument(doc)
  if (relationship === 'authentication') return [keys.write]
  if (relationship === 'assertionMethod') return [keys.authority]
  return null
}
