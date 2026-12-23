import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import type {
  DIDCache,
  DIDResolver,
  MethodRegistry,
  SignedToken,
  VerifyTokenOptions,
  YieldOptions,
} from '@kokuin/token'
import {
  findMethodResolver,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  normalizeDID,
  TokenErrors,
  verifyToken,
} from '@kokuin/token'
import { CodedError } from '@sozai/error'

import { CapabilityErrors } from './error-registry.js'
import { type CapabilitySigner, signAuthorityPayload } from './signer.js'
import { now } from './time.js'
import type { VerifyTokenHook } from './types.js'

export type TokenRevokedErrorParams = { jti: string; options?: ErrorOptions }

const TOKEN_REVOKED_BRAND = '@kokuin/capability/TokenRevokedError'

export class TokenRevokedError extends CodedError {
  static get brand(): string {
    return TOKEN_REVOKED_BRAND
  }

  get brand(): string {
    return TOKEN_REVOKED_BRAND
  }

  constructor({ jti, options }: TokenRevokedErrorParams) {
    super(
      CapabilityErrors.params('TOKEN_REVOKED', {
        message: `Token revoked: ${jti}`,
        data: { jti },
        ...(options && 'cause' in options ? { cause: options.cause } : {}),
      }),
    )
    this.name = 'TokenRevokedError'
  }
}

export function isTokenRevokedError(value: unknown): value is TokenRevokedError {
  return value instanceof Error && (value as { brand?: unknown }).brand === TOKEN_REVOKED_BRAND
}

export type RevocationClaims = {
  jti: string
  iss: string
  rev: true
  iat: number
}

export type RevocationRecord = SignedToken<RevocationClaims>

export type RevocationBackend = {
  add(record: RevocationRecord): Promise<void>
  get(params: RevocationBackendGetParams): Promise<RevocationRecord | undefined>
}

export type RevocationOptions = {
  crypto?: CryptoProvider
  methods?: MethodRegistry
  resolver?: DIDResolver
  cache?: DIDCache
} & YieldOptions

function verifyOptions(
  options?: RevocationOptions,
): Pick<VerifyTokenOptions, 'methods' | 'resolver' | 'cache' | 'historic' | 'crypto' | 'yield'> {
  return {
    crypto: options?.crypto,
    yield: options?.yield,
    methods: options?.methods,
    resolver: options?.resolver,
    cache: options?.cache,
    historic: true,
  }
}

class ProviderFailure extends Error {}

const guardedProviders = new WeakMap<CryptoProvider, CryptoProvider>()

function captureOptions(options?: RevocationOptions): RevocationOptions {
  const crypto = options?.crypto ?? nobleCrypto
  let guarded = guardedProviders.get(crypto)
  if (guarded === undefined) {
    guarded = {
      ...crypto,
      async verify(...args) {
        try {
          return await crypto.verify(...args)
        } catch (cause) {
          throw new ProviderFailure('Crypto provider failed', { cause })
        }
      },
      async verifyBatch(items) {
        try {
          return await crypto.verifyBatch(items)
        } catch (cause) {
          throw new ProviderFailure('Crypto provider failed', { cause })
        }
      },
    }
    guardedProviders.set(crypto, guarded)
  }
  return { ...options, methods: options?.methods?.slice(), crypto: guarded }
}

export function createMemoryRevocationBackend(options?: RevocationOptions): RevocationBackend {
  const captured = captureOptions(options)
  const revoked = new Map<string, Map<string, RevocationRecord>>()
  return {
    async add(record: RevocationRecord): Promise<void> {
      const verified = await verifyToken<RevocationClaims>({
        keyPurpose: 'authority',
        ...verifyOptions(captured),
        token: record,
      }).catch((error: unknown) => {
        throw error instanceof ProviderFailure ? error.cause : error
      })
      if (verified.payload.rev !== true || typeof verified.payload.jti !== 'string') {
        throw new Error('Invalid revocation record')
      }
      const issuer = normalizeDID(verified.payload.iss)
      let records = revoked.get(issuer)
      if (records == null) {
        records = new Map()
        revoked.set(issuer, records)
      }
      records.set(verified.payload.jti, record)
    },
    async get({ jti, issuer }): Promise<RevocationRecord | undefined> {
      return revoked.get(issuer)?.get(jti)
    },
  }
}

async function namesADeniedKey(
  record: RevocationRecord,
  options?: RevocationOptions,
): Promise<boolean> {
  const kid = record.header?.kid
  const iss = record.payload?.iss
  if (typeof kid !== 'string' || typeof iss !== 'string' || options?.methods == null) {
    return false
  }
  const resolveDenySet = findMethodResolver({ registry: options.methods, did: iss })?.resolveDenySet
  if (resolveDenySet == null) {
    return false
  }
  return (await resolveDenySet(iss)).has(kid)
}

function revokesJTI(payload: unknown, jti: string): boolean {
  const claims = payload as { jti?: unknown; rev?: unknown } | null | undefined
  return claims?.rev === true && claims.jti === jti
}

export type CreateRevocationCheckerParams = { backend: RevocationBackend } & RevocationOptions

export function createRevocationChecker({
  backend,
  ...options
}: CreateRevocationCheckerParams): VerifyTokenHook {
  const captured = captureOptions(options)
  return async ({ token, raw: _raw, yield: yieldPolicy }): Promise<void> => {
    const jti = token.payload.jti
    if (jti == null) {
      return
    }
    if (typeof jti !== 'string') {
      throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token: jti must be a string' })
    }
    const iss: unknown = token.payload.iss
    if (typeof iss !== 'string') {
      throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token: iss must be a string' })
    }
    const record = await backend.get({ jti, issuer: normalizeDID(iss) })
    if (record == null) {
      return
    }
    let verified: RevocationRecord
    try {
      verified = await verifyToken<RevocationClaims>({
        keyPurpose: 'authority',
        ...verifyOptions(captured),
        yield: yieldPolicy ?? captured.yield,
        token: record,
      })
    } catch (error) {
      if (error instanceof ProviderFailure) throw error.cause
      const recordIssuer = (record.payload as { iss?: unknown } | null | undefined)?.iss
      if (typeof recordIssuer !== 'string') {
        return
      }
      if (!revokesJTI(record.payload, jti)) {
        return
      }
      const sameIssuer = normalizeDID(recordIssuer) === normalizeDID(iss)
      if (isUnresolvableIssuerError(error) && sameIssuer) {
        throw error
      }
      if (
        isIssuerKeyNotFoundError(error) &&
        sameIssuer &&
        (await namesADeniedKey(record, captured))
      ) {
        // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
        throw new TokenRevokedError({ jti, options: { cause: error } })
      }
      return
    }
    if (
      revokesJTI(verified.payload, jti) &&
      normalizeDID(verified.payload.iss) === normalizeDID(iss)
    ) {
      throw new TokenRevokedError({ jti })
    }
  }
}

export type CreateRevocationRecordParams = YieldOptions & {
  signer: CapabilitySigner
  jti: string
  atTime?: number
}

export async function createRevocationRecord({
  jti,
  signer,
  atTime,
  ...options
}: CreateRevocationRecordParams): Promise<RevocationRecord> {
  return (await signAuthorityPayload({
    signer,
    payload: { jti, rev: true, iat: atTime ?? now() },
    yield: options.yield,
  })) as RevocationRecord
}

export type RevocationBackendGetParams = { jti: string; issuer: string }
