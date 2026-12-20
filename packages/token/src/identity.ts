import {
  agreementAlgorithms,
  type CryptoProvider,
  compositePublicKey,
  deriveCompositeKeyPair,
  nobleCrypto,
  type SignatureAlgorithmName,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import { ed25519 } from '@noble/curves/ed25519.js'
import { randomBytes } from '@noble/hashes/utils.js'
import { maybeYield } from '@sozai/async'
import { concatBytes } from '@sozai/bytes'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { withSpan } from '@sozai/otel'

import { CODECS, getDID, normalizeDID } from './did.js'
import { encodeMultibase } from './multibase.js'
import { type DIDDoc, encodePeer4, isPeer4, validateDeviceDocument } from './peer4.js'
import type { SignedHeader } from './schemas.js'
import type { DIDString, SignedToken } from './types.js'

type BuildSigningIdentityParams = {
  alg: SignatureAlgorithmName
  id: DIDString
  privateKey: Uint8Array
  publicKey: Uint8Array
  crypto: CryptoProvider
}
type BuildIdentityParams = {
  id: DIDString
  longForm: DIDString
  doc: DIDDoc
  keys: Array<ResolvedKey>
  crypto: CryptoProvider
}

const tracer = createTracer('token')

export type KEMKeyNotHeldErrorParams = { message?: string }

export class KEMKeyNotHeldError extends Error {
  constructor({ message = 'Unknown KEM key' }: KEMKeyNotHeldErrorParams = {}) {
    super(message)
    this.name = 'KEMKeyNotHeldError'
  }
}

export type CryptoOptions = { crypto?: CryptoProvider }

export type Identity = { readonly id: DIDString }

export type YieldOptions = {
  yield?: boolean
}

export type SignTokenOptions = YieldOptions & {
  header?: Record<string, unknown>
  kid?: string
  embedLongForm?: boolean
}

export type SigningIdentitySignTokenParams<
  Payload extends Record<string, unknown> = Record<string, unknown>,
> = { payload: Payload } & SignTokenOptions
export type MultiKeyIdentitySignTokenParams<
  Payload extends Record<string, unknown> = Record<string, unknown>,
> = SigningIdentitySignTokenParams<Payload>
export type SigningIdentity = Identity & {
  alg: SignatureAlgorithmName
  signToken: <Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: SigningIdentitySignTokenParams<Payload>,
  ) => Promise<SignedToken<Payload>>
}

export type DecapsulateParams = { enc: Uint8Array; key: string }

export type KEMIdentity = Identity & {
  decapsulate(params: DecapsulateParams): Promise<Uint8Array>
}

export function isKEMIdentity(value: unknown): value is KEMIdentity {
  return (
    typeof value === 'object' &&
    value !== null &&
    'id' in value &&
    typeof value.id === 'string' &&
    'decapsulate' in value &&
    typeof value.decapsulate === 'function' &&
    (!('keys' in value) ||
      (Array.isArray(value.keys) &&
        value.keys.some(
          (key: unknown) =>
            typeof key === 'object' &&
            key !== null &&
            'purpose' in key &&
            key.purpose === 'kem' &&
            'alg' in key &&
            key.alg === 'X-Wing',
        )))
  )
}

export type FullIdentity = SigningIdentity

export type KeySigningIdentity = SigningIdentity & { publicKey: Uint8Array }

export type OwnIdentity = KeySigningIdentity & { privateKey: Uint8Array }

export type IdentityProvider<TValue extends SigningIdentity = SigningIdentity> = {
  provideIdentity(keyID: string): Promise<TValue>
}

export function isSigningIdentity(identity: Identity): identity is SigningIdentity {
  return (
    'id' in identity &&
    typeof identity.id === 'string' &&
    'alg' in identity &&
    typeof identity.alg === 'string' &&
    'signToken' in identity &&
    typeof identity.signToken === 'function'
  )
}

export function isFullIdentity(identity: Identity): identity is FullIdentity {
  return isSigningIdentity(identity)
}

export function isOwnIdentity(identity: Identity): identity is OwnIdentity {
  return isSigningIdentity(identity) && 'publicKey' in identity && 'privateKey' in identity
}

export type CreateSigningIdentityForDIDParams = {
  id: DIDString
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  privateKey: Uint8Array
} & CryptoOptions

export function createSigningIdentityForDID({
  privateKey,
  publicKey,
  alg,
  id,
  ...options
}: CreateSigningIdentityForDIDParams): KeySigningIdentity {
  return buildSigningIdentity({
    alg,
    id,
    privateKey,
    publicKey,
    crypto: options.crypto ?? nobleCrypto,
  })
}

function buildSigningIdentity({
  alg,
  id,
  privateKey,
  publicKey,
  crypto,
}: BuildSigningIdentityParams): KeySigningIdentity {
  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    return withSpan(
      tracer,
      KokuinSpanNames.TOKEN_SIGN,
      {
        attributes: {
          [KokuinAttributeKeys.AUTH_DID]: id,
          [KokuinAttributeKeys.AUTH_ALGORITHM]: alg,
        },
      },
      async () => {
        if (payload.iss != null && payload.iss !== id) {
          throw new Error('Invalid payload: issuer does not match signer')
        }

        const fullHeader = {
          ...(options.header ?? {}),
          typ: 'JWT',
          alg,
        } as SignedHeader
        const fullPayload = { ...payload, iss: id }
        const data = `${b64uFromJSON(fullHeader)}.${b64uFromJSON(fullPayload)}`

        const signingKey = new Uint8Array(privateKey)
        if (options.yield !== false) await maybeYield()
        return {
          header: fullHeader,
          payload: fullPayload,
          signature: toB64U(
            await crypto.sign({ alg, privateKey: signingKey, message: fromUTF(data) }),
          ),
          data,
        }
      },
    )
  }

  return { id, alg, publicKey, signToken }
}

export type CreateSigningIdentityParams = { privateKey: Uint8Array } & CryptoOptions

export function createSigningIdentity({
  privateKey,
  ...options
}: CreateSigningIdentityParams): KeySigningIdentity {
  const publicKey = ed25519.getPublicKey(privateKey)
  return buildSigningIdentity({
    alg: 'EdDSA',
    id: getDID({ codec: CODECS.EdDSA, publicKey }),
    privateKey,
    publicKey,
    crypto: options.crypto ?? nobleCrypto,
  })
}

export type CreateFullIdentityParams = { privateKey: Uint8Array } & CryptoOptions

export function createFullIdentity(
  params: CreateFullIdentityParams,
): FullIdentity & { publicKey: Uint8Array } {
  return createSigningIdentity(params)
}

export function randomIdentity(options: CryptoOptions = {}): OwnIdentity {
  const privateKey = ed25519.utils.randomSecretKey()
  return { ...createFullIdentity({ ...options, privateKey }), privateKey }
}

export type KeyPurpose = 'write' | 'authority' | 'kem'
export type KeyAlg = 'EdDSA' | 'ML-DSA-65-Ed25519' | 'X-Wing'

export type IdentityKeySpec = {
  purpose: KeyPurpose
  alg: KeyAlg
  privateKey?: Uint8Array
}

export type CreateIdentityInput = {
  keys: Array<IdentityKeySpec>
  didMethod?: 'key' | 'peer:4'
}

export type ResolvedKey = {
  fragment: string
  alg: KeyAlg
  purpose: KeyPurpose
  privateKey: Uint8Array
  publicKey: Uint8Array
}

export type SignerKey = {
  alg: SignatureAlgorithmName
  fragment: string
  publicKey: Uint8Array
  privateKey: Uint8Array
}

export type MultiKeyIdentity = KEMIdentity & {
  alg: SignatureAlgorithmName
  id: DIDString
  longForm: DIDString
  doc: DIDDoc
  keys: Array<ResolvedKey>
  writeKey: SignerKey
  authorityKey: SignerKey | null
  signToken<Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: MultiKeyIdentitySignTokenParams<Payload>,
  ): Promise<SignedToken<Payload>>
  signAuthorityToken<Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: MultiKeyIdentitySignTokenParams<Payload>,
  ): Promise<SignedToken<Payload>>
}

const CODEC_ED25519_PUB = new Uint8Array([0xed, 0x01])

function codecFor(alg: KeyAlg): Uint8Array {
  switch (alg) {
    case 'EdDSA':
      return CODEC_ED25519_PUB
    case 'ML-DSA-65-Ed25519': {
      const descriptor = signatureAlgorithms.get(alg)
      if (descriptor == null) throw new Error('Missing composite codec')
      return descriptor.multicodec
    }
    case 'X-Wing': {
      const descriptor = agreementAlgorithms.get(alg)
      if (descriptor == null) throw new Error('Unsupported key agreement algorithm')
      return descriptor.multicodec
    }
  }
}

function publicKeyMultibase(alg: KeyAlg, publicKey: Uint8Array): string {
  return encodeMultibase(concatBytes([codecFor(alg), publicKey]))
}

type GenerateKeyPairParams = { alg: KeyAlg; providedPrivate?: Uint8Array; crypto: CryptoProvider }
type GeneratedKeyPair = { privateKey: Uint8Array; publicKey: Uint8Array }

async function generateKeyPair({
  alg,
  providedPrivate,
  crypto,
}: GenerateKeyPairParams): Promise<GeneratedKeyPair> {
  switch (alg) {
    case 'X-Wing': {
      const seed = new Uint8Array(providedPrivate ?? randomBytes(32))
      const provider = crypto.xwingDeriveKeyPair == null ? nobleCrypto : crypto
      if (provider.xwingDeriveKeyPair == null) throw new Error('X-Wing key derivation unavailable')
      const { publicKey } = await provider.xwingDeriveKeyPair({ seed })
      return { privateKey: seed, publicKey }
    }
    case 'ML-DSA-65-Ed25519': {
      if (providedPrivate != null)
        return { privateKey: providedPrivate, publicKey: compositePublicKey(providedPrivate) }
      const seed = randomBytes(32)
      return crypto.compositeDeriveKeyPair?.({ seed }) ?? deriveCompositeKeyPair({ seed })
    }
    case 'EdDSA': {
      const priv = providedPrivate ?? ed25519.utils.randomSecretKey()
      return { privateKey: priv, publicKey: ed25519.getPublicKey(priv) }
    }
  }
}

function isClassical(spec: IdentityKeySpec): boolean {
  return spec.alg === 'EdDSA'
}

function chooseMethod(input: CreateIdentityInput): 'key' | 'peer:4' {
  if (input.didMethod != null) {
    if (input.didMethod === 'key') {
      const [firstKey, ...rest] = input.keys
      if (firstKey === undefined || rest.length > 0) {
        throw new Error('IdentityError.InvalidMethod: did:key requires exactly one key')
      }
      if (!isClassical(firstKey)) {
        throw new Error('IdentityError.InvalidMethod: did:key requires a classical algorithm')
      }
      if (firstKey.purpose !== 'write') {
        throw new Error('IdentityError.InvalidMethod: did:key requires a signing key')
      }
    }
    return input.didMethod
  }
  const [firstKey, ...rest] = input.keys
  if (
    firstKey !== undefined &&
    rest.length === 0 &&
    isClassical(firstKey) &&
    firstKey.purpose === 'write'
  ) {
    return 'key'
  }
  return 'peer:4'
}

async function resolveKeys(
  input: CreateIdentityInput & CryptoOptions,
): Promise<Array<ResolvedKey>> {
  return Promise.all(
    input.keys.map(async (spec, i) => {
      const { privateKey, publicKey } = await generateKeyPair({
        alg: spec.alg,
        providedPrivate: spec.privateKey,
        crypto: input.crypto ?? nobleCrypto,
      })
      return {
        fragment: `#key-${i}`,
        alg: spec.alg,
        purpose: spec.purpose,
        privateKey,
        publicKey,
      }
    }),
  )
}

function buildDoc(keys: Array<ResolvedKey>): DIDDoc {
  const verificationMethod = keys.map((k) => {
    return {
      id: k.fragment,
      type: 'Multikey',
      publicKeyMultibase: publicKeyMultibase(k.alg, k.publicKey),
    }
  })
  const authentication = keys.filter((k) => k.purpose === 'write').map((k) => k.fragment)
  const assertionMethod = keys.filter((k) => k.purpose === 'authority').map((k) => k.fragment)
  const keyAgreement = keys.filter((k) => k.purpose === 'kem').map((k) => k.fragment)
  const doc: DIDDoc = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    verificationMethod,
  }
  if (authentication.length > 0) doc.authentication = authentication
  if (assertionMethod.length > 0) doc.assertionMethod = assertionMethod
  if (keyAgreement.length > 0) doc.keyAgreement = keyAgreement
  return doc
}

function buildIdentity({ id, longForm, doc, keys, crypto }: BuildIdentityParams): MultiKeyIdentity {
  const primarySig = keys.find((k) => k.purpose === 'write')
  if (primarySig == null) {
    throw new Error('createIdentity requires at least one signing key')
  }
  if (primarySig.alg !== 'EdDSA') throw new Error('Write key must be EdDSA')
  const writeKey: SignerKey = { ...primarySig, alg: 'EdDSA' }
  const authority = keys.find((key) => key.purpose === 'authority')
  const authorityKey: SignerKey | null =
    authority == null ? null : { ...authority, alg: 'ML-DSA-65-Ed25519' }
  const sentTo = new Set<string>()
  const isPeer = isPeer4(id)

  function pickIss(
    payload: Record<string, unknown>,
    embedLongForm: boolean | undefined,
  ): DIDString {
    if (!isPeer) return id
    if (embedLongForm === true) return longForm
    if (embedLongForm === false) return id
    const aud = payload.aud
    if (typeof aud !== 'string') return longForm
    const normalizedAud = normalizeDID(aud)
    if (sentTo.has(normalizedAud)) return id
    sentTo.add(normalizedAud)
    return longForm
  }

  async function signWith<Payload extends Record<string, unknown> = Record<string, unknown>>(
    { payload, ...options }: SigningIdentitySignTokenParams<Payload>,
    key: SignerKey,
  ): Promise<SignedToken<Payload>> {
    if (options.kid != null && options.kid !== key.fragment)
      throw new Error('Signing key does not match entry point')
    const iss = pickIss(payload as Record<string, unknown>, options.embedLongForm)
    const header = {
      ...(options.header ?? {}),
      typ: 'JWT',
      alg: key.alg,
      ...(isPeer ? { kid: key.fragment } : {}),
    } as SignedHeader
    const fullPayload = { ...payload, iss }
    const data = `${b64uFromJSON(header)}.${b64uFromJSON(fullPayload)}`
    const signingKey = new Uint8Array(key.privateKey)
    if (options.yield !== false) await maybeYield()
    return {
      header: header as SignedHeader & Record<string, unknown>,
      payload: fullPayload as Payload & { iss: string },
      signature: toB64U(
        await crypto.sign({ alg: key.alg, privateKey: signingKey, message: fromUTF(data) }),
      ),
      data,
    } as SignedToken<Payload>
  }

  function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: MultiKeyIdentitySignTokenParams<Payload>,
  ): Promise<SignedToken<Payload>> {
    return signWith(params, writeKey)
  }

  async function signAuthorityToken<
    Payload extends Record<string, unknown> = Record<string, unknown>,
  >(params: MultiKeyIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    if (authorityKey == null) throw new Error('Identity has no authority key')
    return signWith(params, authorityKey)
  }

  async function decapsulate({ enc, key }: DecapsulateParams): Promise<Uint8Array> {
    const held = keys.find(
      (entry) =>
        entry.purpose === 'kem' &&
        entry.alg === 'X-Wing' &&
        publicKeyMultibase(entry.alg, entry.publicKey) === key,
    )
    if (held == null) throw new KEMKeyNotHeldError()
    const deriveProvider = crypto.xwingDeriveKeyPair == null ? nobleCrypto : crypto
    const provider = crypto.xwingDecapsulate == null ? nobleCrypto : crypto
    if (deriveProvider.xwingDeriveKeyPair == null || provider.xwingDecapsulate == null)
      throw new Error('X-Wing key operations unavailable')
    const { secretKey } = await deriveProvider.xwingDeriveKeyPair({
      seed: new Uint8Array(held.privateKey),
    })
    return provider.xwingDecapsulate({ secretKey, enc })
  }

  return {
    id,
    longForm,
    doc,
    keys,
    alg: primarySig.alg,
    writeKey,
    authorityKey,
    signAuthorityToken,
    signToken,
    decapsulate,
  }
}

export async function createIdentity(
  input: CreateIdentityInput & CryptoOptions,
): Promise<MultiKeyIdentity> {
  if (input.keys.length === 0) {
    throw new Error('createIdentity requires at least one key')
  }
  const method = chooseMethod(input)
  const keys = await resolveKeys(input)

  if (method === 'key') {
    const [k] = keys
    if (k === undefined) {
      throw new Error('createIdentity requires at least one key')
    }
    const id = getDID({ codec: CODECS.EdDSA, publicKey: k.publicKey })
    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [
        {
          id: '#key-0',
          type: 'Multikey',
          publicKeyMultibase: publicKeyMultibase(k.alg, k.publicKey),
        },
      ],
      authentication: ['#key-0'],
    }
    return buildIdentity({
      id,
      longForm: id,
      doc,
      keys,
      crypto: input.crypto ?? nobleCrypto,
    })
  }

  const doc = buildDoc(keys)
  validateDeviceDocument(doc)
  const { longForm, shortForm } = encodePeer4(doc)
  return buildIdentity({
    id: shortForm,
    longForm,
    doc,
    keys,
    crypto: input.crypto ?? nobleCrypto,
  })
}

export type CreateDeviceIdentityParams = {
  writeSeed: Uint8Array
  authoritySeed: Uint8Array
  agreementSeed: Uint8Array
} & CryptoOptions

export async function createDeviceIdentity({
  writeSeed,
  authoritySeed,
  agreementSeed,
  crypto = nobleCrypto,
}: CreateDeviceIdentityParams): Promise<MultiKeyIdentity> {
  for (const seed of [writeSeed, authoritySeed, agreementSeed]) {
    if (seed.length !== 32) throw new Error('Device seeds must be 32 bytes')
  }
  const authority = await (crypto.compositeDeriveKeyPair?.({ seed: authoritySeed }) ??
    deriveCompositeKeyPair({ seed: authoritySeed }))
  const write = await generateKeyPair({ alg: 'EdDSA', providedPrivate: writeSeed, crypto })
  const agreement = await generateKeyPair({ alg: 'X-Wing', providedPrivate: agreementSeed, crypto })
  const keys: Array<ResolvedKey> = [
    { ...write, alg: 'EdDSA', purpose: 'write', fragment: '#key-0' },
    { ...agreement, alg: 'X-Wing', purpose: 'kem', fragment: '#key-1' },
    { ...authority, alg: 'ML-DSA-65-Ed25519', purpose: 'authority', fragment: '#key-2' },
  ]
  const doc = buildDoc(keys)
  validateDeviceDocument(doc)
  const { longForm, shortForm: id } = encodePeer4(doc)
  return buildIdentity({ id, longForm, doc, keys, crypto })
}
