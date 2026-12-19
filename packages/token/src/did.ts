import {
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { base58 } from '@scure/base'
import { concatBytes } from '@sozai/bytes'

import type { DIDResolver } from './cache.js'
import { findMethodResolver, type MethodRegistry, type ResolvedSigningKey } from './method.js'
import { decodeMultibase } from './multibase.js'
import { type PayloadType, signerKind } from './payload-type.js'
import type { DIDDoc, VerificationMethod } from './peer4.js'
import {
  assertDocWithinMaxSize,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4,
  type Relationship,
  validateDeviceDocument,
  validatedDevice,
  validatePeer4LongForm,
} from './peer4.js'
import { DID_SIGNING_ALGORITHMS, didSigningAlgorithms } from './policy.js'
import type { DIDString } from './types.js'

export type UnresolvableIssuerErrorParams = { message: string; options?: ErrorOptions }
export type IssuerKeyNotFoundErrorParams = { message: string; options?: ErrorOptions }

export type KeyRelationshipErrorParams = {
  kid: string | undefined
  payloadType: PayloadType
  relationship: Relationship
}

export class KeyRelationshipError extends Error {
  kid: string | undefined
  payloadType: PayloadType
  relationship: Relationship

  constructor({ kid, payloadType, relationship }: KeyRelationshipErrorParams) {
    super(`resolveIssuer: kid ${kid} is not an ${relationship} method`)
    this.name = 'KeyRelationshipError'
    this.kid = kid
    this.payloadType = payloadType
    this.relationship = relationship
  }
}

export const CODECS = Object.fromEntries(
  SIGNATURE_ALGORITHM_DESCRIPTORS.map(({ name, multicodec }) => [name, multicodec]),
) as Record<SignatureAlgorithmName, Uint8Array> & Record<'ES256' | 'EdDSA', Uint8Array>

const PREFIX = 'did:key:z'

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
  if (!DID_SIGNING_ALGORITHMS.includes(alg)) throw new Error('Unsupported DID signature codec')
  const descriptor = didSigningAlgorithms.get(alg)
  if (algorithms.get(alg) == null) throw new Error('Unsupported DID signature codec')
  if (descriptor == null) throw new Error('Unsupported DID signature codec')
  return getDID({ codec: descriptor.multicodec, publicKey })
}

export type ReadDIDKeyParams = { did: string; algorithms?: SignatureAlgorithms }

export function readDIDKey({
  did,
  algorithms = didSigningAlgorithms,
}: ReadDIDKeyParams): ResolvedSigningKey {
  if (!did.startsWith(PREFIX)) throw new Error('Invalid DID format')
  const encoded = did.slice(PREFIX.length)
  if (encoded.length > Math.min(algorithms.maxEncodedKey, didSigningAlgorithms.maxEncodedKey))
    throw new Error('Invalid DID format: key too large')
  const split = didSigningAlgorithms.splitMulticodec(base58.decode(encoded))
  if (split == null) throw new Error('Unsupported DID signature codec')
  const supplied = algorithms.get(split.descriptor.name)
  if (supplied == null) throw new Error('Unsupported DID signature codec')
  if (encoded.length > Math.min(split.descriptor.maxEncodedKey, supplied.maxEncodedKey))
    throw new Error('Invalid DID format: key too large')
  if (split.publicKey.length !== split.descriptor.didKeyLength)
    throw new Error('Invalid public key size')
  return { alg: split.descriptor.name, publicKey: new Uint8Array(split.publicKey) }
}

const DID_DOCUMENT_MISSING_BRAND = '@kokuin/token/DIDDocumentMissingError'

const UNRESOLVABLE_ISSUER_BRAND = '@kokuin/token/UnresolvableIssuerError'

export class UnresolvableIssuerError extends Error {
  static get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  constructor(message?: string | UnresolvableIssuerErrorParams, options?: ErrorOptions) {
    super(
      typeof message === 'object' ? message.message : message,
      options ?? (typeof message === 'object' ? message.options : undefined),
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
    super(`DID document missing: ${shortForm}`, options)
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

export class IssuerKeyNotFoundError extends Error {
  static get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  constructor({ message, options }: IssuerKeyNotFoundErrorParams) {
    super(message, options)
    this.name = 'IssuerKeyNotFoundError'
  }
}

export function isIssuerKeyNotFoundError(value: unknown): value is IssuerKeyNotFoundError {
  return (
    value instanceof Error && (value as { brand?: unknown }).brand === ISSUER_KEY_NOT_FOUND_BRAND
  )
}

export type ResolveIssuerHeader = { kid?: string; alg?: string; payloadType?: PayloadType }

export type ResolveIssuerWithDocResult = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  peer4Doc?: { shortForm: string; doc: DIDDoc }
}

export type ResolveIssuerMode = { historic?: boolean }

export type ResolveIssuerParams = {
  iss: string
  payloadType: PayloadType
  algorithms?: SignatureAlgorithms
  header?: ResolveIssuerHeader
  resolver?: DIDResolver
  methods?: MethodRegistry
  historic?: boolean
}

export async function resolveIssuerWithDoc({
  iss,
  payloadType,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<ResolveIssuerWithDocResult> {
  const kind = signerKind(payloadType)
  header = { ...header, payloadType }
  if (kind === 'controller' && !iss.startsWith('did:kokuin:'))
    throw new Error('Controller payload requires a controller issuer')
  if (isPeer4(iss) && iss !== getPeer4ShortForm(iss)) {
    const { shortForm, doc } = validatePeer4LongForm(iss)
    const [alg, publicKey] = resolveKidOrAuth(doc, {
      kid: header.kid,
      alg: header.alg,
      payloadType,
      algorithms,
    })
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  if (iss.startsWith('did:key:')) {
    if (kind !== 'write')
      throw new Error('Authority payload requires a device or controller issuer')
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
            ? await methodResolver.resolveHistoric({ did: iss, header })
            : await methodResolver.resolve({ did: iss, header })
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
      return { alg: resolved.alg, publicKey: resolved.publicKey }
    }
  }

  if (isPeer4(iss)) {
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
      kid: header.kid,
      alg: header.alg,
      payloadType,
      algorithms,
    })
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  throw new UnresolvableIssuerError({ message: `Unknown DID: ${iss}` })
}

export async function resolveIssuer({
  iss,
  payloadType,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<[SignatureAlgorithmName, Uint8Array]> {
  const { alg, publicKey } = await resolveIssuerWithDoc({
    iss,
    payloadType,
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
  payloadType: PayloadType
  alg?: string
  algorithms?: SignatureAlgorithms
}

export function resolveKidOrAuth(
  doc: DIDDoc,
  { kid, payloadType, alg: headerAlg, algorithms = signatureAlgorithms }: ResolveKidOrAuthParams,
): [SignatureAlgorithmName, Uint8Array] {
  const device = validatedDevice(doc)
  const kind = signerKind(payloadType)
  if (kind === 'controller') throw new Error('Controller payload requires a controller issuer')
  const relationship = kind === 'write' ? 'authentication' : 'assertionMethod'
  if (kid != null && !doc.verificationMethod.some((method) => method.id === kid))
    throw new Error(`KidNotFound: ${kid}`)
  const fragment = kid ?? doc[relationship]?.[0]
  if (fragment == null || !doc[relationship]?.includes(fragment)) {
    throw new KeyRelationshipError({ kid: fragment, payloadType, relationship })
  }
  const resolved = resolveKidFromDoc({
    doc,
    kid: fragment,
    algorithms,
    key: kind === 'write' ? device.keys.write : device.keys.authority,
    encoded: kind === 'write' ? device.writeEncoded : device.authorityEncoded,
  })
  if (headerAlg != null && headerAlg !== resolved[0]) {
    throw new Error('Invalid token: header algorithm does not match issuer key')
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
    throw new Error(`KidNotFound: ${kid}`)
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
  return isPeer4(did) ? getPeer4ShortForm(did) : did
}

export type AgreementKey = { alg: string; publicKey: Uint8Array; encoded: string }

export function getAgreementKey(doc: DIDDoc): AgreementKey {
  return validateDeviceDocument(doc).agreement
}

export type SigningKeysOfParams = { did: string; relationship: Relationship }

export function signingKeysOf({
  did,
  relationship,
}: SigningKeysOfParams): Array<ResolvedSigningKey> | null {
  if (did.startsWith('did:key:')) {
    return relationship === 'authentication' ? [readDIDKey({ did })] : null
  }
  if (!isPeer4(did) || did === getPeer4ShortForm(did)) return null
  const { doc } = decodePeer4({ longForm: did })
  const keys = validateDeviceDocument(doc)
  if (relationship === 'authentication') return [keys.write]
  if (relationship === 'assertionMethod') return [keys.authority]
  return null
}
