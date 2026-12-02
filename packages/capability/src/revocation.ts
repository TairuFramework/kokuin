import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import type {
  DIDCache,
  DIDResolver,
  MethodRegistry,
  SignedToken,
  SigningIdentity,
  VerifyTokenOptions,
  YieldOptions,
} from '@kokuin/token'
import {
  findMethodResolver,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  normalizeDID,
  verifyToken,
} from '@kokuin/token'

import { now } from './time.js'
import type { VerifyTokenHook } from './types.js'

export type TokenRevokedErrorParams = { jti: string; options?: ErrorOptions }

const TOKEN_REVOKED_BRAND = '@kokuin/capability/TokenRevokedError'

/**
 * Thrown by the revocation checker when a capability's issuer has revoked it.
 *
 * A type rather than a message so a caller can tell "revoked" from every other failure without
 * matching text. Match with `isTokenRevokedError`, which compares a brand and so holds across
 * duplicated copies of this package.
 */
export class TokenRevokedError extends Error {
  static get brand(): string {
    return TOKEN_REVOKED_BRAND
  }

  /** The brand, readable from an instance — what `isTokenRevokedError` matches on. */
  get brand(): string {
    return TOKEN_REVOKED_BRAND
  }

  constructor({ jti, options }: TokenRevokedErrorParams) {
    super(`Token revoked: ${jti}`, options)
    this.name = 'TokenRevokedError'
  }
}

/** Whether a thrown value is a {@link TokenRevokedError}, by brand rather than `instanceof`. */
export function isTokenRevokedError(value: unknown): value is TokenRevokedError {
  return value instanceof Error && (value as { brand?: unknown }).brand === TOKEN_REVOKED_BRAND
}

export type RevocationClaims = {
  jti: string
  iss: string
  rev: true
  iat: number
}

/**
 * A revocation record is an authenticated statement, signed by a token's issuer, that the
 * token identified by `jti` is revoked. The signature and the `iss` claim let a checker verify
 * that only the issuer of a token can revoke it — an unauthenticated record cannot revoke
 * another issuer's token.
 */
export type RevocationRecord = SignedToken<RevocationClaims>

export type RevocationBackend = {
  /**
   * Store a revocation record. Implementations SHOULD reject records that fail signature
   * verification, but the checker re-verifies on use and does not rely on this.
   */
  add(record: RevocationRecord): Promise<void>
  /**
   * Look up the record `issuer` signed for `jti`. `issuer` is already normalized (`normalizeDID`).
   *
   * Implementations MUST scope records by issuer as well as `jti`. Anyone can sign a valid record
   * for any `jti`, so a store keyed by `jti` alone lets a foreign record displace the real one —
   * overwrite it (last write wins) or pre-empt it (first write wins) — and the checker, which only
   * honours the token's own issuer, then lets the revoked token through.
   */
  get(params: RevocationBackendGetParams): Promise<RevocationRecord | undefined>
}

/**
 * How a revocation record's issuer is resolved, mirroring the three resolution inputs
 * `DelegationChainOptions` already carries.
 *
 * All three matter now that an unresolvable issuer is a hard rejection rather than a silent pass:
 * a record this cannot resolve denies the capability, so every issuer shape a deployment uses
 * must have a way in. Both the backend and the checker take these, since each verifies
 * independently.
 */
export type RevocationOptions = {
  crypto?: CryptoProvider
  /**
   * DID method registry. Required when a record is signed by a method that cannot be resolved
   * from the identifier alone, such as `did:kokuin:`.
   */
  methods?: MethodRegistry
  /** Resolver for `did:peer:4` short forms not in `cache`. */
  resolver?: DIDResolver
  /** DID cache for `did:peer:4` issuers. Populated on long-form first contact. */
  cache?: DIDCache
} & YieldOptions

// Spread into both `verifyToken` calls so the two paths cannot drift. `historic` is set, not
// forwarded: a revocation record is a past-minted artefact that must stay checkable, so without it a
// rotating issuer (`did:kokuin:`) would have every record it signed stop verifying at its next
// routine rotate — reading here as "not revoked". A `reset` still invalidates it (it discards the
// generation). See `DIDMethodResolver.resolveHistoric`.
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

// Keep operational failures distinct from invalid peer records until the refusal catch.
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
  // issuer (normalized) -> jti -> record. Scoped by issuer so one issuer's record can never
  // displace another's for the same `jti` — see `RevocationBackend.get`.
  const revoked = new Map<string, Map<string, RevocationRecord>>()
  return {
    async add(record: RevocationRecord): Promise<void> {
      // Verify the record's signature before trusting it. Without this, a forged record could
      // be stored and later used to revoke another issuer's token.
      const verified = await verifyToken<RevocationClaims>({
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

/**
 * Does this record name a key its issuer published and has since **denied**? The distinction keeps
 * the remedy for a leaked key from undoing the profile's own revocations: revoking a key makes every
 * record it signed stop verifying, and the catch below reads that as "not evidence of anything" — so
 * without this, denying a compromised key silently resurrects every capability its records revoked.
 *
 * A record naming a never-published key is still a forgery, ignored (anyone can mint one — the
 * plant-a-record DoS the catch stops). A **denied** key is different: producing the record needed the
 * private half of a key the DID published, so only the issuer or whoever compromised it could, and
 * honouring it only ever subtracts authority. The thief's planted revocations surviving the remedy is
 * the bounded harm.
 *
 * Only reachable for a `did:kokuin:` issuer, whose resolver publishes a deny set; other methods answer
 * `false`. `kid` and the deny set's key entries share one spelling, so this is a membership test. A
 * resolver that has a deny set and cannot produce it throws — fails closed, like
 * `assertAudienceNotRevoked`.
 */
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

/**
 * Does this payload state a revocation of `jti`? A record is evidence about the one token it names,
 * and only if it says it is a revocation. The backend files rows under a `jti` the record does not
 * have to repeat, so without this a genuine revocation of one token, or any other token its issuer
 * signed (a capability, say), filed under another `jti` would revoke that token instead.
 *
 * Read from an untrusted, possibly unverified payload, so it tolerates any shape.
 */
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
    // Records are filed under a string `jti`: any other value fails closed rather than going
    // unchecked.
    if (typeof jti !== 'string') {
      throw new Error('Invalid token: jti must be a string')
    }
    // Records are filed under a string issuer too. A verified token always has one; a token handed
    // to the hook unverified may not.
    const iss: unknown = token.payload.iss
    if (typeof iss !== 'string') {
      throw new Error('Invalid token: iss must be a string')
    }
    // Ask for this token's issuer only: a record any other identity signed could not revoke it, and
    // a store keyed by `jti` alone would let such a record hide the real one.
    const record = await backend.get({ jti, issuer: normalizeDID(iss) })
    if (record == null) {
      return
    }
    // Re-verify at the point of use: the backend is an extension point and may return an
    // unverified record. A record with an invalid signature does not revoke anything.
    let verified: RevocationRecord
    try {
      verified = await verifyToken<RevocationClaims>({
        ...verifyOptions(captured),
        yield: yieldPolicy ?? captured.yield,
        token: record,
      })
    } catch (error) {
      if (error instanceof ProviderFailure) throw error.cause
      // The two failures are not symmetric; collapsing them fails open. An *invalidly signed* record
      // is evidence of nothing (anyone can mint one), so it is ignored — the `return` below. An
      // *unresolvable issuer* is different: the record may be genuine and we cannot tell, so "could
      // not check" must propagate rather than pass.
      //
      // Gated on the record's *unverified* `iss` naming this token's issuer, which is sound because of
      // which way it decides: a record claiming another issuer could not revoke this token anyway.
      // Without the gate, the untrusted backend could deny any capability by returning a record naming
      // an unresolvable DID it invented.
      // The backend is untrusted and may hand back any decoded shape: a record with no string `iss`
      // names no issuer, so it is not evidence -- and must not throw, or one malformed row denies
      // every check of its `jti`.
      const recordIssuer = (record.payload as { iss?: unknown } | null | undefined)?.iss
      if (typeof recordIssuer !== 'string') {
        return
      }
      // Same reasoning for a record that does not state a revocation of this `jti`: even verified it
      // could not revoke this token, so neither "could not check" nor a denied key can apply to it.
      if (!revokesJTI(record.payload, jti)) {
        return
      }
      const sameIssuer = normalizeDID(recordIssuer) === normalizeDID(iss)
      if (isUnresolvableIssuerError(error) && sameIssuer) {
        throw error
      }
      // A third reading: signed by a key this issuer published and has since revoked — not "evidence
      // of nothing", see {@link namesADeniedKey}. Only for this token's own issuer.
      if (
        isIssuerKeyNotFoundError(error) &&
        sameIssuer &&
        (await namesADeniedKey(record, captured))
      ) {
        // Same error as the verified path below; the resolution failure rides along as `cause`.
        // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
        throw new TokenRevokedError({ jti, options: { cause: error } })
      }
      return
    }
    // Only the issuer of a token may revoke it: the record's issuer must match the token's.
    // A revocation signed by anyone else does not apply, nor does a record that is not a
    // revocation of this `jti` (see {@link revokesJTI}).
    if (
      revokesJTI(verified.payload, jti) &&
      normalizeDID(verified.payload.iss) === normalizeDID(iss)
    ) {
      throw new TokenRevokedError({ jti })
    }
  }
}

export type CreateRevocationRecordParams = YieldOptions & {
  signer: SigningIdentity
  jti: string
  /** Issued-at time in Unix seconds; defaults to the system clock. */
  atTime?: number
}

export async function createRevocationRecord({
  jti,
  signer,
  atTime,
  ...options
}: CreateRevocationRecordParams): Promise<RevocationRecord> {
  // `signToken` injects the signer's own DID as `iss`, so a caller cannot mint a record for
  // another issuer. The record names no audience, so a `did:peer:4` signer embeds its long form
  // there — the checker above normalizes both sides before comparing, so either form matches.
  return (await signer.signToken({
    payload: { jti, rev: true, iat: atTime ?? now() },
    yield: options.yield,
  })) as RevocationRecord
}

export type RevocationBackendGetParams = { jti: string; issuer: string }
