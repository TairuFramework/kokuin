import {
  agreementAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
} from '@kokuin/crypto'
import { base58 } from '@scure/base'
import { concatBytes } from '@sozai/bytes'

import type { DIDResolver } from './cache.js'
import { findMethodResolver, type MethodRegistry, type ResolvedSigningKey } from './method.js'
import { decodeMultibase } from './multibase.js'
import type { DIDDoc, VerificationMethod } from './peer4.js'
import {
  assertDocWithinMaxSize,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4,
  validatePeer4LongForm,
} from './peer4.js'
import { didSigningAlgorithms } from './policy.js'
import type { DIDString } from './types.js'

export type UnresolvableIssuerErrorParams = { message: string; options?: ErrorOptions }
export type IssuerKeyNotFoundErrorParams = { message: string; options?: ErrorOptions }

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
  const descriptor = algorithms.get(alg)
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
  if (encoded.length > algorithms.maxEncodedKey)
    throw new Error('Invalid DID format: key too large')
  const split = algorithms.splitMulticodec(base58.decode(encoded))
  if (split == null) throw new Error('Unsupported DID signature codec')
  if (encoded.length > split.descriptor.maxEncodedKey)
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

export type ResolveIssuerHeader = { kid?: string }

export type ResolveIssuerWithDocResult = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  peer4Doc?: { shortForm: string; doc: DIDDoc }
}

export type ResolveIssuerMode = { historic?: boolean }

export type ResolveIssuerParams = {
  iss: string
  algorithms?: SignatureAlgorithms
  header?: ResolveIssuerHeader
  resolver?: DIDResolver
  methods?: MethodRegistry
  historic?: boolean
}

export async function resolveIssuerWithDoc({
  iss,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = didSigningAlgorithms,
}: ResolveIssuerParams): Promise<ResolveIssuerWithDocResult> {
  if (isPeer4(iss) && iss !== getPeer4ShortForm(iss)) {
    const { shortForm, doc } = validatePeer4LongForm(iss)
    const [alg, publicKey] = resolveKidOrAuth(doc, header.kid, algorithms)
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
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
        if (isIssuerKeyNotFoundError(cause) || isDIDDocumentMissingError(cause)) {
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
    const [alg, publicKey] = resolveKidOrAuth(doc, header.kid, algorithms)
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  if (!hasKeyPrefix(iss)) {
    throw new UnresolvableIssuerError({ message: `Unknown DID: ${iss}` })
  }
  return readDIDKey({ did: iss, algorithms })
}

function hasKeyPrefix(did: string): boolean {
  return did.startsWith(PREFIX)
}

export async function resolveIssuer({
  iss,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = didSigningAlgorithms,
}: ResolveIssuerParams): Promise<[SignatureAlgorithmName, Uint8Array]> {
  const { alg, publicKey } = await resolveIssuerWithDoc({
    iss,
    header,
    resolver,
    methods,
    historic,
    algorithms,
  })
  return [alg, publicKey]
}

export function resolveKidOrAuth(
  doc: DIDDoc,
  kid: string | undefined,
  algorithms: SignatureAlgorithms,
): [SignatureAlgorithmName, Uint8Array] {
  if (kid == null) {
    const firstAuth = doc.authentication?.[0]
    if (firstAuth == null) {
      throw new Error(
        'resolveIssuer: did:peer:4 token missing kid and doc has no authentication entries',
      )
    }
    return resolveKidFromDoc(doc, firstAuth, algorithms)
  }
  const method = (doc.verificationMethod as Array<VerificationMethod>).find((m) => m.id === kid)
  if (method == null) {
    throw new Error(`KidNotFound: ${kid}`)
  }
  const auth = doc.authentication
  if (auth == null || !auth.includes(kid)) {
    throw new Error(`resolveIssuer: kid ${kid} is not an authentication method`)
  }
  return resolveKidFromDoc(doc, kid, algorithms)
}

function resolveKidFromDoc(
  doc: DIDDoc,
  kid: string,
  algorithms: SignatureAlgorithms,
): [SignatureAlgorithmName, Uint8Array] {
  const method = (doc.verificationMethod as Array<VerificationMethod>).find((m) => m.id === kid)
  if (method == null) {
    throw new Error(`KidNotFound: ${kid}`)
  }
  if (method.publicKeyMultibase.length > algorithms.maxEncodedKey) {
    throw new Error('Invalid verification method: key too large')
  }
  const bytes = decodeMultibase(method.publicKeyMultibase)
  const split = algorithms.splitMulticodec(bytes)
  if (split == null) {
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

export function getAgreementKey(doc: DIDDoc): AgreementKey | null {
  for (const fragment of doc.keyAgreement ?? []) {
    const method = doc.verificationMethod.find((entry) => entry.id === fragment)
    if (method == null || method.publicKeyMultibase.length > agreementAlgorithms.maxEncodedKey)
      continue
    let bytes: Uint8Array
    try {
      bytes = decodeMultibase(method.publicKeyMultibase)
    } catch {
      continue
    }
    const split = agreementAlgorithms.splitMulticodec(bytes)
    if (split == null || method.publicKeyMultibase.length > split.descriptor.maxEncodedKey) continue
    return {
      alg: split.descriptor.name,
      publicKey: new Uint8Array(split.publicKey),
      encoded: method.publicKeyMultibase,
    }
  }
  return null
}

export type SigningKeysOfParams = { did: string; algorithms?: SignatureAlgorithms }

export function signingKeysOf(
  input: string | SigningKeysOfParams,
): Array<ResolvedSigningKey> | null {
  const { did, algorithms = didSigningAlgorithms } =
    typeof input === 'string' ? { did: input } : input
  if (did.startsWith('did:key:')) {
    return [readDIDKey({ did, algorithms })]
  }
  if (!isPeer4(did) || did === getPeer4ShortForm(did)) {
    return null
  }
  const { doc } = decodePeer4({ longForm: did })
  const keys: Array<ResolvedSigningKey> = []
  for (const id of doc.authentication ?? []) {
    const method = doc.verificationMethod.find((entry) => entry.id === id)
    if (method == null || method.publicKeyMultibase.length > algorithms.maxEncodedKey) {
      continue
    }
    let info: [ResolvedSigningKey['alg'], Uint8Array] | null = null
    try {
      const split = algorithms.splitMulticodec(decodeMultibase(method.publicKeyMultibase))
      info =
        split == null || method.publicKeyMultibase.length > split.descriptor.maxEncodedKey
          ? null
          : [split.descriptor.name, new Uint8Array(split.publicKey)]
    } catch {
      continue
    }
    if (info != null) {
      keys.push({ alg: info[0], publicKey: info[1] })
    }
  }
  return keys
}
