import type { CryptoProvider } from '@kokuin/crypto'
import type {
  DIDCache,
  DIDResolver,
  MethodRegistry,
  SignedToken,
  Verifiers,
  YieldOptions,
} from '@kokuin/token'

export type VerifyTokenHook = (params: VerifyTokenHookParams) => void | Promise<void>

export type DelegationChainOptions = {
  crypto?: CryptoProvider
  atTime?: number
  maxDepth?: number
  verifyToken?: VerifyTokenHook
  cache?: DIDCache
  resolver?: DIDResolver
  methods?: MethodRegistry
  verifiers?: Verifiers
  maxMemberGrantLifetime?: number
} & YieldOptions

export type CreateCapabilityOptions = {
  atTime?: number
  crypto?: CryptoProvider
  parentCapability?: string
  cache?: DIDCache
  resolver?: DIDResolver
  methods?: MethodRegistry
  verifiers?: Verifiers
  member?: MemberClaim
} & YieldOptions

export type MemberClaim = { add: string; g: number }

export type Permission = {
  act: string | Array<string>
  res: string | Array<string>
}

export type CapabilityPayload = Permission & {
  iss: string
  sub: string
  aud: string
  exp?: number
  iat?: number
  jti?: string
  cnf?: ConfirmationClaim
  mbr?: MemberClaim
}

export type ConfirmationClaim = { kid?: string; [member: string]: unknown }

export type CapabilityToken<
  Payload extends CapabilityPayload = CapabilityPayload,
  Header extends Record<string, unknown> = Record<string, unknown>,
> = SignedToken<Payload, Header>

export type SignCapabilityPayload = Omit<CapabilityPayload, 'iss'> & { iss?: string }

export type VerifyTokenHookParams = { token: CapabilityToken; raw: string } & YieldOptions
