export { isUnresolvableIssuerError, UnresolvableIssuerError } from '@kokuin/token'

export { AUDIENCE_REVOKED, DENY_SET_UNAVAILABLE } from './audience.js'
export { audienceConfirmation } from './controller.js'
export type {
  AssertValidDelegationParams,
  CheckCapabilityParams,
  CheckDelegationChainParams,
  CreateCapabilityParams,
} from './delegation.js'
export {
  assertValidDelegation,
  checkCapability,
  checkDelegationChain,
  createCapability,
  DEFAULT_MAX_DELEGATION_DEPTH,
} from './delegation.js'
export { CAPABILITY_DIGEST_PATTERN, capabilityDigest } from './digest.js'
export { CapabilityErrors } from './error-registry.js'
export type { AssertMemberRootParams } from './member.js'
export {
  assertMemberRoot,
  DEFAULT_MEMBER_GRANT_LIFETIME,
  MEMBER_GRANT_KEY_MISMATCH,
  MEMBER_GRANT_NO_IAT,
  MEMBER_GRANT_NO_RESOLVER,
  MEMBER_GRANT_NOT_MEMBER,
  MEMBER_GRANT_PAST_LEASE,
  MEMBER_GRANT_TOO_LONG,
} from './member.js'
export type { HasPartsMatchParams, HasPermissionParams, IsMatchParams } from './patterns.js'
export { assertValidPattern, hasPartsMatch, hasPermission, isMatch } from './patterns.js'
export type {
  CreateRevocationCheckerParams,
  CreateRevocationRecordParams,
  RevocationBackend,
  RevocationBackendGetParams,
  RevocationClaims,
  RevocationOptions,
  RevocationRecord,
  TokenRevokedErrorParams,
} from './revocation.js'
export {
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  isTokenRevokedError,
  TokenRevokedError,
} from './revocation.js'
export type {
  AssertCapabilityLifetimePolicyParams,
  AssertNonExpiredParams,
  AssertValidIssuedAtParams,
  AssertValidNotBeforeParams,
} from './time.js'
export {
  assertCapabilityLifetimePolicy,
  assertNonExpired,
  assertValidIssuedAt,
  assertValidNotBefore,
  type CapabilityLifetimePolicyOptions,
  DEFAULT_MAX_CAPABILITY_LIFETIME_SECONDS,
  now,
} from './time.js'
export { assertCapabilityToken, isCapabilityToken } from './token.js'
export type {
  CapabilityPayload,
  CapabilityToken,
  ConfirmationClaim,
  CreateCapabilityOptions,
  DelegationChainOptions,
  MemberClaim,
  Permission,
  SignCapabilityPayload,
  VerifyTokenHook,
  VerifyTokenHookParams,
} from './types.js'
