import type { CapabilityToken } from '@kokuin/capability'
import {
  CapabilityErrors,
  createRevocationChecker,
  isTokenRevokedError,
  type RevocationBackend,
  type RevocationClaims,
  type RevocationOptions,
  type RevocationRecord,
  TokenRevokedError,
  type VerifyTokenHook,
} from '@kokuin/capability'
import {
  decodeSignedToken,
  isIssuerKeyNotFoundError,
  type MethodRegistry,
  normalizeDID,
  type SignedToken,
  type YieldOptions,
} from '@kokuin/token'
import { CodedError } from '@sozai/error'

import type { DelegationStoreAPI } from './api.js'

export type VerifiedRevocationErrorParams = {
  message: string
  jti?: string
  options?: ErrorOptions
}

const VERIFIED_REVOCATION_BRAND = '@kokuin/store-delegation/VerifiedRevocationError'

export class VerifiedRevocationError extends CodedError {
  get brand(): string {
    return VERIFIED_REVOCATION_BRAND
  }

  constructor({ message, jti, options }: VerifiedRevocationErrorParams) {
    super(
      CapabilityErrors.params('TOKEN_REVOKED', {
        message,
        data: jti == null ? undefined : { jti },
        ...(options && 'cause' in options ? { cause: options.cause } : {}),
      }),
    )
    this.name = 'VerifiedRevocationError'
  }
}

export function createDelegationRevocationBackend(api: DelegationStoreAPI): RevocationBackend {
  return {
    async add(): Promise<void> {},
    async get({ jti, issuer }) {
      const row = await api.getRevocationByIssuer({ jti, issuer })
      return row == null ? undefined : readRevocation(row.revocation_token, jti)
    },
  }
}

function readRevocation(token: string, jti: string): RevocationRecord | undefined {
  let decoded: SignedToken
  try {
    decoded = decodeSignedToken(token)
  } catch (cause) {
    // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
    throw new TokenRevokedError({ jti, options: { cause } })
  }
  const { payload, ...record } = decoded
  if (payload.jti !== jti || payload.rev !== true) return undefined
  if (!isRevocationClaims(payload)) throw new TokenRevokedError({ jti })
  return { ...record, payload }
}

function isRevocationClaims(claims: Record<string, unknown>): claims is RevocationClaims {
  return (
    typeof claims.iss === 'string' &&
    typeof claims.jti === 'string' &&
    claims.rev === true &&
    typeof claims.iat === 'number'
  )
}

export type DelegationRevocationVerdictParams = {
  token: CapabilityToken
  raw: string
} & YieldOptions

type Verdict = (params: DelegationRevocationVerdictParams) => Promise<boolean>

function createDelegationRevocationVerdict(
  api: DelegationStoreAPI,
  input?: RevocationOptions,
): Verdict {
  const options = input === undefined ? undefined : { ...input, methods: input.methods?.slice() }
  const backend = createDelegationRevocationBackend(api)
  return async ({ token, raw, yield: yieldPolicy }) => {
    const ownIssuer = normalizeDID(token.payload.iss)
    const isOwnIssuer = (args: Array<unknown>): boolean => {
      const first = args[0]
      const did = typeof first === 'object' && first !== null && 'did' in first ? first.did : first
      return typeof did === 'string' && normalizeDID(did.split('#')[0] ?? did) === ownIssuer
    }
    let dependencyFault: unknown
    let hadDependencyFault = false
    const recordFault = (error: unknown): void => {
      if (isIssuerKeyNotFoundError(error) || isTokenRevokedError(error)) {
        return
      }
      if (!hadDependencyFault) {
        dependencyFault = error
        hadDependencyFault = true
      }
    }
    const wrap = <Args extends Array<unknown>, Result>(
      fn: (...args: Args) => Promise<Result>,
      counts: (args: Args) => boolean,
    ) => {
      return async (...args: Args): Promise<Result> => {
        try {
          return await fn(...args)
        } catch (error) {
          if (counts(args)) {
            recordFault(error)
          }
          throw error
        }
      }
    }
    const trackedMethods: MethodRegistry | undefined = options?.methods?.map((base) => {
      return {
        method: base.method,
        resolve: wrap(base.resolve.bind(base), isOwnIssuer),
        ...(base.resolveHistoric == null
          ? {}
          : { resolveHistoric: wrap(base.resolveHistoric.bind(base), isOwnIssuer) }),
        ...(base.resolveDenySet == null
          ? {}
          : { resolveDenySet: wrap(base.resolveDenySet.bind(base), isOwnIssuer) }),
        ...(base.resolveAgreementKey == null
          ? {}
          : { resolveAgreementKey: wrap(base.resolveAgreementKey.bind(base), isOwnIssuer) }),
      }
    })
    const trackedBackend: RevocationBackend = {
      add: backend.add,
      get: wrap(backend.get, () => true),
    }
    try {
      await createRevocationChecker({
        ...options,
        backend: trackedBackend,
        methods: trackedMethods,
      })({ token, raw, yield: yieldPolicy })
    } catch (error) {
      if (hadDependencyFault) throw dependencyFault
      if (CapabilityErrors.is(error, 'TOKEN_REVOKED')) return true
      throw error
    }
    if (hadDependencyFault) throw dependencyFault
    return false
  }
}

export type CreateDelegationRevocationCheckerParams = {
  api: DelegationStoreAPI
} & RevocationOptions

export function createDelegationRevocationChecker({
  api,
  ...options
}: CreateDelegationRevocationCheckerParams): VerifyTokenHook & { verdict: Verdict } {
  const verdict = createDelegationRevocationVerdict(api, options)
  const checker: VerifyTokenHook = async ({ token, raw, yield: yieldPolicy }) => {
    if (await verdict({ token, raw, yield: yieldPolicy })) {
      throw new VerifiedRevocationError({
        jti: token.payload.jti,
        message: `Token revoked: ${token.payload.jti}`,
      })
    }
  }
  return Object.assign(checker, { verdict })
}
