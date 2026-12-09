import {
  agreementAlgorithms,
  type CryptoProvider,
  nobleCrypto,
  type SignatureAlgorithmName,
} from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { randomBytes } from '@noble/hashes/utils.js'
import { maybeYield } from '@sozai/async'
import { concatBytes } from '@sozai/bytes'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { withSpan } from '@sozai/otel'

import { CODECS, getDID, normalizeDID } from './did.js'
import { encodeMultibase } from './multibase.js'
import { type DIDDoc, encodePeer4, isPeer4 } from './peer4.js'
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
export type KeyAgreementIdentityAgreeKeyParams = { ephemeralPublicKey: Uint8Array }
export type MultiKeyIdentityAgreeKeyParams = KeyAgreementIdentityAgreeKeyParams & { kid?: string }

export type SigningIdentity = Identity & {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  signToken: <Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: SigningIdentitySignTokenParams<Payload>,
  ) => Promise<SignedToken<Payload>>
}

export type KeyAgreementIdentity = Identity & {
  agreeKey({ ephemeralPublicKey }: KeyAgreementIdentityAgreeKeyParams): Promise<Uint8Array>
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

export type FullIdentity = SigningIdentity & KeyAgreementIdentity

export type OwnIdentity = FullIdentity & { privateKey: Uint8Array }

export type IdentityProvider<TValue extends SigningIdentity = SigningIdentity> = {
  provideIdentity(keyID: string): Promise<TValue>
}

export function isSigningIdentity(identity: Identity): identity is SigningIdentity {
  return (
    'publicKey' in identity &&
    'signToken' in identity &&
    typeof (identity as SigningIdentity).signToken === 'function'
  )
}

export function isKeyAgreementIdentity(identity: Identity): identity is KeyAgreementIdentity {
  return 'agreeKey' in identity && typeof (identity as KeyAgreementIdentity).agreeKey === 'function'
}

export function isFullIdentity(identity: Identity): identity is FullIdentity {
  return isSigningIdentity(identity) && isKeyAgreementIdentity(identity)
}

export function isOwnIdentity(identity: Identity): identity is OwnIdentity {
  return isFullIdentity(identity) && 'privateKey' in identity
}

export type CreateSigningIdentityForDIDParams = {
  id: DIDString
  privateKey: Uint8Array
} & CryptoOptions

export function createSigningIdentityForDID({
  privateKey,
  id,
  ...options
}: CreateSigningIdentityForDIDParams): SigningIdentity {
  return buildSigningIdentity({
    alg: 'EdDSA',
    id,
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
    crypto: options.crypto ?? nobleCrypto,
  })
}

function buildSigningIdentity({
  alg,
  id,
  privateKey,
  publicKey,
  crypto,
}: BuildSigningIdentityParams): SigningIdentity {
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
}: CreateSigningIdentityParams): SigningIdentity {
  const publicKey = ed25519.getPublicKey(privateKey)
  return buildSigningIdentity({
    alg: 'EdDSA',
    id: getDID({ codec: CODECS.EdDSA, publicKey }),
    privateKey,
    publicKey,
    crypto: options.crypto ?? nobleCrypto,
  })
}

export function createKeyAgreementIdentity(privateKey: Uint8Array): KeyAgreementIdentity {
  const publicKey = ed25519.getPublicKey(privateKey)
  const id = getDID({ codec: CODECS.EdDSA, publicKey })
  const x25519Private = ed25519.utils.toMontgomerySecret(privateKey)

  async function agreeKey({
    ephemeralPublicKey,
  }: KeyAgreementIdentityAgreeKeyParams): Promise<Uint8Array> {
    return x25519.getSharedSecret(x25519Private, ephemeralPublicKey)
  }

  return { id, agreeKey }
}

export type CreateKeyAgreementIdentityForDIDParams = { id: DIDString; x25519PrivateKey: Uint8Array }

export function createKeyAgreementIdentityForDID({
  x25519PrivateKey,
  id,
}: CreateKeyAgreementIdentityForDIDParams): KeyAgreementIdentity {
  async function agreeKey({
    ephemeralPublicKey,
  }: KeyAgreementIdentityAgreeKeyParams): Promise<Uint8Array> {
    return x25519.getSharedSecret(x25519PrivateKey, ephemeralPublicKey)
  }
  return { id, agreeKey }
}

export type CreateFullIdentityParams = { privateKey: Uint8Array } & CryptoOptions

export function createFullIdentity({
  privateKey,
  ...options
}: CreateFullIdentityParams): FullIdentity {
  const signing = createSigningIdentity({ ...options, privateKey })
  const keyAgreement = createKeyAgreementIdentity(privateKey)
  return { ...signing, ...keyAgreement }
}

export function randomIdentity(options: CryptoOptions = {}): OwnIdentity {
  const privateKey = ed25519.utils.randomSecretKey()
  return { ...createFullIdentity({ ...options, privateKey }), privateKey }
}

export type KeyPurpose = 'sig' | 'kem'
export type KeyAlg = 'EdDSA' | 'X25519' | 'X-Wing'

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

export type MultiKeyIdentity = KEMIdentity & {
  alg: SignatureAlgorithmName
  id: DIDString
  longForm: DIDString
  doc: DIDDoc
  keys: Array<ResolvedKey>
  publicKey: Uint8Array
  privateKey: Uint8Array
  signToken<Payload extends Record<string, unknown> = Record<string, unknown>>(
    params: MultiKeyIdentitySignTokenParams<Payload>,
  ): Promise<SignedToken<Payload>>
  agreeKey({ ephemeralPublicKey, kid }: MultiKeyIdentityAgreeKeyParams): Promise<Uint8Array>
}

const CODEC_ED25519_PUB = new Uint8Array([0xed, 0x01])
const CODEC_X25519_PUB = new Uint8Array([0xec, 0x01])

function codecFor(alg: KeyAlg): Uint8Array {
  switch (alg) {
    case 'EdDSA':
      return CODEC_ED25519_PUB
    case 'X25519':
      return CODEC_X25519_PUB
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
    case 'EdDSA': {
      const priv = providedPrivate ?? ed25519.utils.randomSecretKey()
      return { privateKey: priv, publicKey: ed25519.getPublicKey(priv) }
    }
    case 'X25519': {
      const priv = providedPrivate ?? x25519.utils.randomSecretKey()
      return { privateKey: priv, publicKey: x25519.getPublicKey(priv) }
    }
  }
}

function isClassical(spec: IdentityKeySpec): boolean {
  return spec.alg === 'EdDSA' || spec.alg === 'X25519'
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
      if (firstKey.purpose !== 'sig') {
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
    firstKey.purpose === 'sig'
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
  const authentication = keys.filter((k) => k.purpose === 'sig').map((k) => k.fragment)
  const keyAgreement = keys.filter((k) => k.purpose === 'kem').map((k) => k.fragment)
  const doc: DIDDoc = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    verificationMethod,
  }
  if (authentication.length > 0) doc.authentication = authentication
  if (keyAgreement.length > 0) doc.keyAgreement = keyAgreement
  return doc
}

function pickSigningKey(keys: Array<ResolvedKey>, kid?: string): ResolvedKey {
  if (kid != null) {
    const found = keys.find((k) => k.fragment === kid)
    if (found == null) throw new Error(`KidNotFound: ${kid}`)
    if (found.purpose !== 'sig') throw new Error(`Kid is not a signing key: ${kid}`)
    return found
  }
  const first = keys.find((k) => k.purpose === 'sig')
  if (first == null) throw new Error('No signing key in identity')
  return first
}

function pickAgreementSecret(keys: Array<ResolvedKey>, isPeer: boolean, kid?: string): Uint8Array {
  if (kid != null) {
    const found = keys.find((key) => key.fragment === kid)
    if (found == null) throw new Error(`KidNotFound: ${kid}`)
    if (found.purpose !== 'kem' || found.alg !== 'X25519') {
      throw new Error(`Kid is not a KEM X25519 key: ${kid}`)
    }
    return found.privateKey
  }
  const kem = keys.find((key) => key.purpose === 'kem' && key.alg === 'X25519')
  if (kem != null) {
    return kem.privateKey
  }
  if (!isPeer) {
    const sig = keys.find((key) => key.purpose === 'sig' && key.alg === 'EdDSA')
    if (sig != null) {
      return ed25519.utils.toMontgomerySecret(sig.privateKey)
    }
  }
  throw new Error('No KEM key in identity')
}

function buildIdentity({ id, longForm, doc, keys, crypto }: BuildIdentityParams): MultiKeyIdentity {
  const primarySig = keys.find((k) => k.purpose === 'sig')
  if (primarySig == null) {
    throw new Error('createIdentity requires at least one signing key')
  }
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

  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    const key = pickSigningKey(keys, options.kid)
    const iss = pickIss(payload as Record<string, unknown>, options.embedLongForm)
    const header = {
      ...(options.header ?? {}),
      typ: 'JWT',
      alg: key.alg,
      ...(isPeer ? { kid: key.fragment } : {}),
    } as SignedHeader
    const fullPayload = { ...payload, iss }
    const data = `${b64uFromJSON(header)}.${b64uFromJSON(fullPayload)}`
    if (key.alg !== 'EdDSA') throw new Error('X25519 cannot sign')
    const signingKey = new Uint8Array(key.privateKey)
    if (options.yield !== false) await maybeYield()
    return {
      header: header as SignedHeader & Record<string, unknown>,
      payload: fullPayload as Payload & { iss: string },
      signature: toB64U(
        await crypto.sign({ alg: 'EdDSA', privateKey: signingKey, message: fromUTF(data) }),
      ),
      data,
    } as SignedToken<Payload>
  }

  async function agreeKey({
    ephemeralPublicKey,
    kid,
  }: MultiKeyIdentityAgreeKeyParams): Promise<Uint8Array> {
    return x25519.getSharedSecret(pickAgreementSecret(keys, isPeer, kid), ephemeralPublicKey)
  }

  async function decapsulate({ enc, key }: DecapsulateParams): Promise<Uint8Array> {
    const held = keys.find(
      (entry) =>
        entry.purpose === 'kem' &&
        entry.alg === 'X-Wing' &&
        publicKeyMultibase(entry.alg, entry.publicKey) === key,
    )
    if (held == null) throw new Error('Unknown KEM key')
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
    publicKey: primarySig.publicKey,
    privateKey: primarySig.privateKey,
    signToken,
    agreeKey,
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
  const { longForm, shortForm } = encodePeer4(doc)
  return buildIdentity({
    id: shortForm,
    longForm,
    doc,
    keys,
    crypto: input.crypto ?? nobleCrypto,
  })
}
