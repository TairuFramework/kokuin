import { type CryptoProvider, nobleCrypto, type SignatureAlgorithmName } from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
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
  /** Set false to skip cooperative yields for this call. Defaults to true. */
  yield?: boolean
}

export type SignTokenOptions = YieldOptions & {
  /** Extra header fields merged into the signed JWS header. */
  header?: Record<string, unknown>
  /** Pick a non-primary signing key by fragment (e.g. "#key-1"). */
  kid?: string
  /**
   * Override the long-form policy for did:peer:4 identities.
   * - true: always use long form (no-op for did:key, where longForm === id).
   * - false: always use short form.
   * - undefined (default): long form on the first token to a given `payload.aud`, short form
   *   thereafter; and always long form when the payload names no single string audience, since
   *   there is then no audience to key first contact on and the recipient may hold no cached
   *   document for this DID.
   */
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

/**
 * Create a signing identity for an Ed25519 private key under a caller-supplied DID.
 *
 * `createSigningIdentity` derives the DID *from* the key, which only works for `did:key`. A method
 * whose identifier is not a function of the current key — `did:kokuin:`, where the key rotates under
 * a fixed inception digest — must supply its own `id`, so `iss` is the method's DID, not the key's
 * `did:key`. The caller owns the pairing: nothing here checks `id` resolves to `privateKey`'s public
 * key, and a mismatch produces tokens that verify nowhere.
 */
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

// Shared body. Takes `publicKey` rather than deriving it, so `createSigningIdentity` — which
// needs the public key anyway to build the `did:key` — derives it once instead of twice.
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

/**
 * Create a signing identity from an Ed25519 private key.
 */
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

/**
 * Create a key-agreement identity from an Ed25519 private key.
 * Uses X25519 key derivation for ECDH key agreement.
 */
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

/**
 * A key-agreement identity for a **raw X25519 private key** under a caller-supplied DID.
 *
 * The counterpart of {@link createSigningIdentityForDID} for the agreement half. Two differences from
 * {@link createKeyAgreementIdentity}: the identifier is supplied (a `did:kokuin:` key rotates under a
 * fixed inception digest, so `id` cannot be a function of the key), and the input is the X25519 scalar
 * itself rather than an Ed25519 key to Montgomery-convert — a controller derives an independent
 * agreement keypair, not the Montgomery form of its signing key.
 */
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

/**
 * Create a full identity (signing + key agreement) from an Ed25519 private key.
 */
export type CreateFullIdentityParams = { privateKey: Uint8Array } & CryptoOptions

export function createFullIdentity({
  privateKey,
  ...options
}: CreateFullIdentityParams): FullIdentity {
  const signing = createSigningIdentity({ ...options, privateKey })
  const keyAgreement = createKeyAgreementIdentity(privateKey)
  return { ...signing, ...keyAgreement }
}

/**
 * Generate a random identity with a new Ed25519 private key.
 */
export function randomIdentity(options: CryptoOptions = {}): OwnIdentity {
  const privateKey = ed25519.utils.randomSecretKey()
  return { ...createFullIdentity({ ...options, privateKey }), privateKey }
}

// ─── createIdentity builder ────────────────────────────────────────────────

export type KeyPurpose = 'sig' | 'kem'
export type KeyAlg = 'EdDSA' | 'X25519'

export type IdentityKeySpec = {
  purpose: KeyPurpose
  alg: KeyAlg
  /**
   * Optional caller-supplied private key bytes.
   *
   * - When provided, the key pair is derived deterministically from these bytes.
   *   For a single-key spec on `did:peer:4`, this means the resulting short form
   *   is also deterministic — useful for reproducible identities (tests, seed-based
   *   recovery, restoring an identity from a stored secret).
   * - When omitted, a fresh random key is generated via the algorithm's
   *   `randomSecretKey()` utility (Ed25519 or X25519).
   *
   * The caller owns the lifecycle of the supplied bytes.
   */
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

export type MultiKeyIdentity = {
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
  }
}

function publicKeyMultibase(alg: KeyAlg, publicKey: Uint8Array): string {
  return encodeMultibase(concatBytes([codecFor(alg), publicKey]))
}

function generateKeyPair(
  alg: KeyAlg,
  providedPrivate?: Uint8Array,
): { privateKey: Uint8Array; publicKey: Uint8Array } {
  switch (alg) {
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

function resolveKeys(input: CreateIdentityInput): Array<ResolvedKey> {
  return input.keys.map((spec, i) => {
    const { privateKey, publicKey } = generateKeyPair(spec.alg, spec.privateKey)
    return {
      fragment: `#key-${i}`,
      alg: spec.alg,
      purpose: spec.purpose,
      privateKey,
      publicKey,
    }
  })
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

/**
 * The X25519 private scalar this identity agrees with, for `kid` or by default.
 *
 * A peer:4 identity uses its published `keyAgreement` key. A `did:key` EdDSA identity has no
 * published agreement key — a sender derives one from its signing key via the birational map —
 * so it must derive the matching secret the same way, exactly as `createKeyAgreementIdentity` does.
 */
function pickAgreementSecret(keys: Array<ResolvedKey>, isPeer: boolean, kid?: string): Uint8Array {
  if (kid != null) {
    // No birational fallback here, unlike the no-kid branch below: a kid names one specific
    // key, so falling back to a *different*, derived key would silently agree with the wrong
    // secret. For did:key, agreeKey({ ephemeralPublicKey, kid: '#key-0' }) throws while
    // agreeKey({ ephemeralPublicKey }) succeeds. This asymmetry is unreachable through
    // decryptToken (@kokuin/jwe): it never supplies kid, and KeyAgreementIdentity's params
    // do not include it.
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
    // No single named audience: there is nothing to key first-contact on, and the recipient may
    // never have seen this doc. Embed the long form so the token resolves standalone.
    if (typeof aud !== 'string') return longForm
    const normalizedAud = normalizeDID(aud)
    if (sentTo.has(normalizedAud)) return id
    // Concurrent sign() calls with the same new aud may both emit long-form; recipient cache writes are idempotent so this is acceptable.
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
  }
}

/**
 * Build a multi-key identity from one or more key specs.
 *
 * DID method selection:
 * - Single classical (`EdDSA` / `X25519`) signing key with no override → `did:key`.
 * - Anything else (multiple keys, KEM-only, any non-classical algorithm) → `did:peer:4`.
 * - Caller may force a method via `input.didMethod`. Invalid combinations throw
 *   `IdentityError.InvalidMethod` (e.g. forcing `did:key` with multiple keys).
 *
 * Key resolution:
 * - Each `IdentityKeySpec.privateKey` is honored when present (deterministic), otherwise
 *   a fresh random key is generated. See {@link IdentityKeySpec.privateKey}.
 * - At least one signing key (`purpose: 'sig'`) is required; the first becomes the
 *   identity's primary signing key and seeds `publicKey` / `privateKey` on the result.
 *
 * For `did:peer:4`, the returned `id` is the short form (hash of the doc) and is
 * deterministic with respect to the resolved keys — providing the same `privateKey`
 * bytes across runs yields the same short form. `longForm` carries the full doc and
 * is what peers exchange for first contact (see `signToken({ embedLongForm })`).
 *
 * @throws `Error` when `input.keys` is empty or no `sig` key is provided.
 * @throws `IdentityError.InvalidMethod` when `didMethod` cannot satisfy the key set.
 */
export async function createIdentity(
  input: CreateIdentityInput & CryptoOptions,
): Promise<MultiKeyIdentity> {
  if (input.keys.length === 0) {
    throw new Error('createIdentity requires at least one key')
  }
  const method = chooseMethod(input)
  const keys = resolveKeys(input)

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
