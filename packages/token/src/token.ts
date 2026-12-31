import {
  type CryptoProvider,
  nobleCrypto,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import { fromB64U, fromUTF, toB64U } from '@sozai/codec'
import { withSpan } from '@sozai/otel'
import { isType, ValidationError } from '@sozai/schema'

import type { DIDCache, DIDCacheGet, DIDCacheSet, DIDResolver } from './cache.js'
import { resolveIssuerWithDoc } from './did.js'
import { TokenErrors } from './error-registry.js'
import { isControllerDID, isKeyDID, isPeer4DID } from './identifiers.js'
import type { CryptoOptions, SigningIdentity, YieldOptions } from './identity.js'
import { assertSigningKeyPurpose, type SigningKeyPurpose } from './key-purpose.js'
import type { DIDMethodResolver, MethodRegistry } from './method.js'
import { AUTHORITY_KEY_ALGORITHM } from './policy.js'
import {
  createSignedHeaderValidator,
  type SignatureAlgorithm,
  type SignedPayload,
  validateSignedPayload,
  validateUnsignedHeader,
} from './schemas.js'
import { assertTimeClaimsValid, type TimeValidationOptions } from './time.js'
import type { DIDString, SignedToken, Token, UnsignedToken, VerifiedToken } from './types.js'
import {
  decodeTokenPart,
  getVerifiableData,
  invalidTokenPart,
  isRecord,
  matchesVerifiableData,
} from './utils.js'
import { getVerifier, type Verifiers } from './verifier.js'

type SamePolicyParams = { known: Provenance; policy: VerificationPolicy; iss: unknown }

const tokenTracer = createTracer('token')

const verifiedTokens = new WeakSet<object>()

const verifiedTokenData = new WeakMap<object, string>()

const historicallyVerifiedTokens = new WeakSet<object>()

function captureMethods(methods?: MethodRegistry): MethodRegistry | undefined {
  return methods?.map((method) => {
    return {
      ...method,
      method: method.method,
      resolve: method.resolve.bind(method),
      resolveHistoric: method.resolveHistoric?.bind(method),
    }
  })
}

type MethodPolicy = Pick<DIDMethodResolver, 'method' | 'resolve' | 'resolveHistoric'> & {
  source: DIDMethodResolver
}

type VerificationPolicy = {
  keyPurpose: SigningKeyPurpose
  algorithms: SignatureAlgorithms | undefined
  crypto: CryptoProvider
  verifiers: Verifiers
  resolver: DIDResolver | undefined
  cache: DIDCache | undefined
  methods: MethodRegistry | undefined
  methodPolicy: Array<MethodPolicy> | undefined
  cacheGet: DIDCacheGet | undefined
  cacheSet: DIDCacheSet | undefined
}
type Provenance = {
  policy: VerificationPolicy
  alg: SignatureAlgorithm
  signature: string
  publicKey: string
}
const provenance = new WeakMap<object, Provenance>()

function capturePolicy(options: VerifyTokenOptions): VerificationPolicy {
  return {
    keyPurpose: options.keyPurpose,
    algorithms: options.algorithms,
    crypto: options.crypto ?? nobleCrypto,
    verifiers: { ...options.verifiers },
    resolver: options.resolver,
    cache: options.cache,
    methods: captureMethods(options.methods),
    methodPolicy: options.methods?.map((method) => {
      return {
        source: method,
        method: method.method,
        resolve: method.resolve,
        resolveHistoric: method.resolveHistoric,
      }
    }),
    cacheGet: options.cache?.get,
    cacheSet: options.cache?.set,
  }
}

function samePolicy({ known, policy, iss }: SamePolicyParams): boolean {
  const prior = known.policy
  return (
    prior.keyPurpose === policy.keyPurpose &&
    prior.algorithms === undefined &&
    policy.algorithms === undefined &&
    prior.crypto === policy.crypto &&
    prior.verifiers[known.alg] === policy.verifiers[known.alg] &&
    prior.resolver === policy.resolver &&
    prior.cache === policy.cache &&
    prior.cacheGet === policy.cacheGet &&
    prior.cacheSet === policy.cacheSet &&
    ((typeof iss === 'string' && isPeer4DID(iss)) ||
      ((prior.methodPolicy?.length ?? 0) === (policy.methodPolicy?.length ?? 0) &&
        (prior.methodPolicy ?? []).every((method, index) => {
          const next = policy.methodPolicy?.[index]
          return (
            next !== undefined &&
            method.source === next.source &&
            method.method === next.method &&
            method.resolve === next.resolve &&
            method.resolveHistoric === next.resolveHistoric
          )
        })))
  )
}

export type VerifyTokenOptions = TimeValidationOptions &
  CryptoOptions &
  YieldOptions & {
    keyPurpose: SigningKeyPurpose
    algorithms?: SignatureAlgorithms
    verifiers?: Verifiers
    resolver?: DIDResolver
    cache?: DIDCache
    methods?: MethodRegistry
    audience?: DIDString | Array<DIDString>
    historic?: boolean
    allowUnsigned?: boolean
  }

function assertAudienceValid(
  payload: Record<string, unknown>,
  audience?: DIDString | Array<DIDString>,
): void {
  if (audience == null) {
    return
  }
  const aud = payload.aud
  const allowed = Array.isArray(audience) ? audience : [audience]
  if (typeof aud !== 'string' || !allowed.includes(aud as DIDString)) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: `Invalid token: audience ${typeof aud === 'string' ? `"${aud}"` : 'missing'} not accepted`,
    })
  }
}

function assertSignedForAudience(audience?: string | Array<string>): void {
  if (audience != null) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token: audience validation requires a signed token',
    })
  }
}

function assertUnsignedAllowed(allowUnsigned: boolean): void {
  if (!allowUnsigned) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token: unsigned tokens rejected, pass allowUnsigned to accept',
    })
  }
}

function assertSignedPayload(payload: unknown): asserts payload is SignedPayload {
  const result = validateSignedPayload(payload)
  if (result instanceof ValidationError) {
    throw new ValidationError(
      result.schema,
      undefined,
      result.issues.map((issue) => issue.details),
    )
  }
}

function decodeSignature(signature: string): Uint8Array {
  try {
    return fromB64U(signature)
  } catch {
    // biome-ignore lint/style/useErrorCause: The cause can hold text of the token.
    throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token: malformed signature' })
  }
}

export type VerifySignedPayloadInput<
  Payload extends Record<string, unknown> = Record<string, unknown>,
> = CryptoOptions &
  YieldOptions & {
    signature: Uint8Array
    payload: Payload
    header: { alg?: string; kid?: string }
    data: Uint8Array | string
    keyPurpose: SigningKeyPurpose
    algorithms?: SignatureAlgorithms
    verifiers?: Verifiers
    resolver?: DIDResolver
    cache?: DIDCache
    methods?: MethodRegistry
    historic?: boolean
  }

type SignedPayloadInput = Omit<VerifySignedPayloadInput, 'payload'> & { payload: unknown }

type VerifiedPayload = {
  payload: SignedPayload & Record<string, unknown>
  publicKey: Uint8Array
  alg: SignatureAlgorithm
}

async function verifySignedPayloadWithPolicy(input: SignedPayloadInput): Promise<VerifiedPayload> {
  const { payload, header, resolver, historic, algorithms = signatureAlgorithms } = input
  assertSigningKeyPurpose(input.keyPurpose)
  const sourceCache = input.cache
  const cache =
    sourceCache == null
      ? undefined
      : {
          get: sourceCache.get.bind(sourceCache),
          set: sourceCache.set.bind(sourceCache),
        }
  const signature = new Uint8Array(input.signature)
  const message = typeof input.data === 'string' ? fromUTF(input.data) : new Uint8Array(input.data)
  const verifiers = { ...input.verifiers }
  const methods = captureMethods(input.methods)
  const crypto = input.crypto ?? nobleCrypto
  assertSignedPayload(payload)
  const effectiveResolver: DIDResolver | undefined =
    cache == null
      ? resolver
      : async (did) => {
          const cached = await cache.get(did)
          if (cached != null) return cached
          return resolver != null ? resolver(did) : undefined
        }
  const { alg, publicKey, peer4Doc } = await resolveIssuerWithDoc({
    iss: payload.iss,
    keyPurpose: input.keyPurpose,
    header: { kid: header.kid, alg: header.alg },
    resolver: effectiveResolver,
    methods,
    historic,
    algorithms: input.algorithms,
  })
  if (header.alg !== alg) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token: header algorithm does not match issuer key',
    })
  }
  const verify = getVerifier({
    keyPurpose: input.keyPurpose,
    algorithm: alg,
    algorithms,
    verifiers,
    crypto,
    yield: input.yield,
  })
  const key = new Uint8Array(publicKey)
  const verified = await verify({ signature, message, publicKey: key })
  if (!verified) {
    throw TokenErrors.create('INVALID_SIGNATURE', { message: 'Invalid signature' })
  }
  if (cache != null && peer4Doc != null) {
    await cache.set({ shortForm: peer4Doc.shortForm, doc: peer4Doc.doc })
  }
  return { payload, publicKey: key, alg }
}

export async function verifySignedPayload<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>(input: VerifySignedPayloadInput<Payload>): Promise<Uint8Array> {
  return (await verifySignedPayloadWithPolicy(input)).publicKey
}

export type CreateTokenGuardsParams = { algorithms?: SignatureAlgorithms }

export type TokenGuards = {
  isSignedToken<Payload extends SignedPayload = SignedPayload>(
    token: unknown,
  ): token is SignedToken<Payload>
  isVerifiedToken<Payload extends SignedPayload = SignedPayload>(
    token: unknown,
  ): token is VerifiedToken<Payload>
}

export function createTokenGuards({
  algorithms = signatureAlgorithms,
}: CreateTokenGuardsParams): TokenGuards {
  const validateHeader = createSignedHeaderValidator({ algorithms })
  function isSignedToken<Payload extends SignedPayload = SignedPayload>(
    token: unknown,
  ): token is SignedToken<Payload> {
    if (typeof token !== 'object' || token === null) return false
    const t = token as SignedToken<Payload>
    return (
      isType(validateHeader, t.header) &&
      isType(validateSignedPayload, t.payload) &&
      typeof t.signature === 'string'
    )
  }
  function isVerifiedToken<Payload extends SignedPayload = SignedPayload>(
    token: unknown,
  ): token is VerifiedToken<Payload> {
    return (
      isSignedToken(token) &&
      (token as VerifiedToken<Payload>).verifiedPublicKey != null &&
      verifiedTokens.has(token)
    )
  }
  return { isSignedToken, isVerifiedToken }
}

export const { isSignedToken, isVerifiedToken } = createTokenGuards({})

export function isUnsignedToken<Payload extends Record<string, unknown>>(
  token: unknown,
): token is UnsignedToken<Payload> {
  if (typeof token !== 'object' || token === null) {
    return false
  }
  return isType(validateUnsignedHeader, (token as UnsignedToken<Payload>).header)
}

export type CreateUnsignedTokenParams<
  Payload extends Record<string, unknown>,
  Header extends Record<string, unknown> = Record<string, unknown>,
> = { payload: Payload; header?: Header }

export function createUnsignedToken<
  Payload extends Record<string, unknown>,
  Header extends Record<string, unknown> = Record<string, unknown>,
>({ header, payload }: CreateUnsignedTokenParams<Payload, Header>): UnsignedToken<Payload, Header> {
  return { header: { ...(header ?? ({} as Header)), typ: 'JWT', alg: 'none' }, payload }
}

export type SignTokenParams<
  Payload extends Record<string, unknown>,
  Header extends Record<string, unknown>,
> = {
  signer: Pick<SigningIdentity, 'id' | 'signToken'>
  token: Token<Payload, Header>
  algorithms?: SignatureAlgorithms
} & YieldOptions

export async function signToken<
  Payload extends Record<string, unknown>,
  Header extends Record<string, unknown>,
>({
  token,
  signer,
  algorithms = signatureAlgorithms,
  ...options
}: SignTokenParams<Payload, Header>): Promise<SignedToken<Payload, Header>> {
  if (
    createTokenGuards({ algorithms }).isSignedToken(token) &&
    token.header.alg === AUTHORITY_KEY_ALGORITHM &&
    !isControllerDID(token.payload.iss)
  ) {
    throw new Error('Write signing cannot reuse an authority token')
  }
  return createTokenGuards({ algorithms }).isSignedToken(token)
    ? (token as SignedToken<Payload, Header>)
    : ((await signer.signToken({
        payload: token.payload,
        header: token.header,
        ...options,
      })) as SignedToken<Payload, Header>)
}

function assertVerifiedDataUnchanged(token: SignedToken<Record<string, unknown>>): void {
  const data = verifiedTokenData.get(token)
  if (data == null || !matchesVerifiableData(token, data)) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token: data does not match header and payload',
    })
  }
}

async function verifyTokenInner<Payload extends Record<string, unknown> = Record<string, unknown>>(
  token: Token<Payload> | string,
  options: VerifyTokenOptions,
): Promise<Token<Payload>> {
  assertSigningKeyPurpose(options.keyPurpose)
  const policy = capturePolicy(options)
  const {
    keyPurpose,
    crypto,
    algorithms: suppliedAlgorithms,
    verifiers,
    resolver,
    cache,
    methods,
    audience: inputAudience,
    allowUnsigned = false,
    historic,
    yield: shouldYield,
    methodPolicy: _methodPolicy,
    cacheGet: _cacheGet,
    cacheSet: _cacheSet,
    ...timeOptions
  } = { ...options, ...policy }
  const algorithms = suppliedAlgorithms ?? signatureAlgorithms
  const guards = createTokenGuards({ algorithms })
  const audience = Array.isArray(inputAudience) ? inputAudience.slice() : inputAudience
  if (typeof token !== 'string') {
    if (isUnsignedToken(token)) {
      assertSignedForAudience(audience)
      assertUnsignedAllowed(allowUnsigned)
      if (!isRecord(token.payload)) throw invalidTokenPart('payload')
      assertTimeClaimsValid({ payload: token.payload as Record<string, unknown>, ...timeOptions })
      return token
    }
    if (guards.isVerifiedToken(token)) assertVerifiedDataUnchanged(token)
    const known = typeof token === 'object' ? provenance.get(token) : undefined
    if (
      guards.isVerifiedToken(token) &&
      known !== undefined &&
      samePolicy({ known, policy, iss: token.payload.iss }) &&
      token.verifiedFor === keyPurpose &&
      known.signature === token.signature &&
      known.publicKey === toB64U(token.verifiedPublicKey) &&
      !(historic !== true && historicallyVerifiedTokens.has(token))
    ) {
      if (isControllerDID(token.payload.iss) || isKeyDID(token.payload.iss)) {
        const resolved = await resolveIssuerWithDoc({
          iss: token.payload.iss,
          keyPurpose,
          header: token.header,
          methods,
          historic,
          algorithms: suppliedAlgorithms,
          resolver,
        })
        assertVerifiedDataUnchanged(token)
        if (
          known.signature !== token.signature ||
          known.publicKey !== toB64U(token.verifiedPublicKey)
        ) {
          throw TokenErrors.create('INVALID_TOKEN', {
            message: 'Invalid token: verified signature or key changed',
          })
        }
        if (resolved.alg !== token.header.alg) {
          throw TokenErrors.create('INVALID_TOKEN', {
            message: 'Invalid token: header algorithm does not match issuer key',
          })
        }
        if (resolved.alg !== known.alg || toB64U(resolved.publicKey) !== known.publicKey) {
          throw TokenErrors.create('INVALID_TOKEN', {
            message: 'Invalid token: issuer key changed',
          })
        }
      }
      assertTimeClaimsValid({ payload: token.payload as Record<string, unknown>, ...timeOptions })
      assertAudienceValid(token.payload as Record<string, unknown>, audience)
      return token
    }
    if (guards.isSignedToken(token)) {
      const data = getVerifiableData(token)
      const [headerPart, payloadPart] = data.split('.')
      if (headerPart === undefined || payloadPart === undefined)
        throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token data' })
      const header = decodeTokenPart(headerPart, 'header')
      if (!isType(createSignedHeaderValidator({ algorithms }), header)) {
        throw invalidTokenPart('header')
      }
      const snapshot = { ...token, header, payload: decodeTokenPart(payloadPart, 'payload') }
      const {
        payload,
        publicKey: verifiedPublicKey,
        alg,
      } = await verifySignedPayloadWithPolicy({
        keyPurpose,
        signature: decodeSignature(snapshot.signature),
        payload: snapshot.payload,
        header,
        data,
        crypto,
        algorithms: suppliedAlgorithms,
        verifiers,
        resolver,
        cache,
        methods,
        historic,
        yield: shouldYield,
      })
      assertTimeClaimsValid({ payload, ...timeOptions })
      assertAudienceValid(payload, audience)
      const result = {
        ...snapshot,
        data,
        verifiedFor: keyPurpose,
        verifiedPublicKey,
      } as Token<Payload>
      verifiedTokens.add(result)
      verifiedTokenData.set(result, data)
      provenance.set(result, {
        policy,
        alg,
        signature: snapshot.signature,
        publicKey: toB64U(verifiedPublicKey),
      })
      if (historic === true) {
        historicallyVerifiedTokens.add(result)
      }
      return result
    }
    throw TokenErrors.create('UNSUPPORTED_TOKEN', { message: 'Unsupported token' })
  }

  const parts = token.split('.')
  if (parts.length !== 3) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token format: expected 3 parts separated by dots',
    })
  }
  const [encodedHeader, encodedPayload, signature] = parts
  if (encodedHeader === undefined || encodedPayload === undefined) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token format: expected 3 parts separated by dots',
    })
  }

  const header = decodeTokenPart(encodedHeader, 'header')
  if (!isRecord(header) || header.typ !== 'JWT') {
    throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token header type' })
  }
  if (header.alg === 'none') {
    assertSignedForAudience(audience)
    assertUnsignedAllowed(allowUnsigned)
    const payload = decodeTokenPart(encodedPayload, 'payload')
    if (!isRecord(payload)) throw invalidTokenPart('payload')
    assertTimeClaimsValid({ payload, ...timeOptions })
    return { header, payload } as UnsignedToken<Payload>
  }

  if (typeof header.alg === 'string' && algorithms.get(header.alg) != null) {
    if (signature == null) {
      throw TokenErrors.create('MISSING_SIGNATURE', {
        message: 'Missing signature for token with signed header',
      })
    }

    if (!isType(createSignedHeaderValidator({ algorithms }), header)) {
      throw invalidTokenPart('header')
    }
    const data = `${encodedHeader}.${encodedPayload}`
    const {
      payload,
      publicKey: verifiedPublicKey,
      alg,
    } = await verifySignedPayloadWithPolicy({
      keyPurpose,
      payload: decodeTokenPart(encodedPayload, 'payload'),
      signature: decodeSignature(signature),
      header,
      data,
      crypto,
      algorithms: suppliedAlgorithms,
      verifiers,
      resolver,
      cache,
      methods,
      historic,
      yield: shouldYield,
    })
    assertTimeClaimsValid({ payload, ...timeOptions })
    assertAudienceValid(payload, audience)
    const result = {
      data,
      header,
      payload,
      signature,
      verifiedFor: keyPurpose,
      verifiedPublicKey,
    } as Token<Payload>
    verifiedTokens.add(result)
    verifiedTokenData.set(result, data)
    provenance.set(result, { policy, alg, signature, publicKey: toB64U(verifiedPublicKey) })
    if (historic === true) {
      historicallyVerifiedTokens.add(result)
    }
    return result
  }

  throw TokenErrors.create('UNSUPPORTED_ALGORITHM', { message: 'Unsupported signature algorithm' })
}

export type VerifyTokenParams<Payload extends Record<string, unknown> = Record<string, unknown>> = {
  token: Token<Payload> | string
} & VerifyTokenOptions

export async function verifyToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>({
  token,
  ...options
}: VerifyTokenParams<Payload> & { allowUnsigned?: false }): Promise<VerifiedToken<Payload>>
export async function verifyToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>({
  token,
  ...options
}: VerifyTokenParams<Payload> & { allowUnsigned: true }): Promise<Token<Payload>>
export async function verifyToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>({ token, ...options }: VerifyTokenParams<Payload>): Promise<Token<Payload>>
export async function verifyToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>({ token, ...options }: VerifyTokenParams<Payload>): Promise<Token<Payload>> {
  return withSpan({
    tracer: tokenTracer,
    name: KokuinSpanNames.TOKEN_VERIFY,
    options: {},
    fn: async (span) => {
      const result = await verifyTokenInner(token, options)
      if (createTokenGuards({ algorithms: options.algorithms }).isSignedToken(result)) {
        span.setAttribute(
          KokuinAttributeKeys.AUTH_DID,
          (result.payload as Record<string, unknown>).iss as string,
        )
        span.setAttribute(KokuinAttributeKeys.AUTH_ALGORITHM, result.header.alg)
      }
      return result
    },
  })
}
