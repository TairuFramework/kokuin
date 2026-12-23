import {
  AUTHORITY_KEY_ALGORITHM,
  findMethodResolver,
  type ResolvedMember,
  type ResolvedSigningKey,
  signingKeysOf,
} from '@kokuin/token'
import { equalBytes } from '@sozai/bytes'

import { assertAudienceNotRevoked } from './audience.js'
import { CapabilityErrors } from './error-registry.js'
import { assertNonExpired, assertValidIssuedAt, assertValidNotBefore } from './time.js'
import type { CapabilityPayload, DelegationChainOptions, MemberClaim } from './types.js'

export const DEFAULT_MEMBER_GRANT_LIFETIME = 43_200

export const MEMBER_GRANT_NO_RESOLVER =
  "Invalid capability: the subject's method cannot resolve management members"

export const MEMBER_GRANT_NOT_MEMBER =
  'Invalid capability: issuer is not an effective management member of the subject'

export const MEMBER_GRANT_KEY_MISMATCH =
  'Invalid capability: issuer does not carry exactly the key the subject pins for the member'

export const MEMBER_GRANT_PAST_LEASE =
  "Invalid capability: member grant expires after the issuer's lease"

export const MEMBER_GRANT_TOO_LONG = 'Invalid capability: member grant lifetime exceeds the maximum'

export const MEMBER_GRANT_NO_IAT = 'Invalid capability: member grant has no iat'

export function isMemberClaim(value: unknown): value is MemberClaim {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false
  }
  if (Object.keys(value).length !== 2) {
    return false
  }
  const { add, g } = value as Record<string, unknown>
  return typeof add === 'string' && add !== '' && Number.isSafeInteger(g) && (g as number) >= 0
}

function carriesExactly(iss: string, pinned: ResolvedSigningKey): boolean {
  let keys: Array<ResolvedSigningKey> | null
  try {
    keys = signingKeysOf({ did: iss, relationship: 'assertionMethod' })
  } catch {
    return false
  }
  if (keys == null || keys.length !== 1) {
    return false
  }
  const [key] = keys
  return (
    key != null &&
    key.alg === pinned.alg &&
    key.alg === AUTHORITY_KEY_ALGORITHM &&
    equalBytes(key.publicKey, pinned.publicKey)
  )
}

export type AssertMemberRootParams = {
  payload: CapabilityPayload
  time: number
} & DelegationChainOptions

export async function assertMemberRoot({
  time,
  payload,
  ...options
}: AssertMemberRootParams): Promise<void> {
  const { iss, sub, mbr } = payload
  if (!isMemberClaim(mbr)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_NOT_MEMBER}: malformed mbr claim`,
    })
  }

  const resolveMember =
    options.methods == null
      ? undefined
      : findMethodResolver({ registry: options.methods, did: sub })?.resolveMember
  if (resolveMember == null) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_NO_RESOLVER}: ${sub}`,
    })
  }

  let member: ResolvedMember
  try {
    member = await resolveMember({ subject: sub, member: { did: iss, add: mbr.add, gen: mbr.g } })
  } catch (cause) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_NOT_MEMBER}: ${iss}`,
      cause,
    })
  }

  if (!carriesExactly(iss, member.authorityKey)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_KEY_MISMATCH}: ${iss}`,
    })
  }

  const { exp, iat } = payload
  if (typeof exp !== 'number' || !(exp <= member.lease)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_PAST_LEASE}: ${member.lease}`,
    })
  }
  if (typeof iat !== 'number') {
    throw CapabilityErrors.create('INVALID_CAPABILITY', { message: MEMBER_GRANT_NO_IAT })
  }
  const maxLifetime = options.maxMemberGrantLifetime ?? DEFAULT_MEMBER_GRANT_LIFETIME
  if (!(exp - iat <= maxLifetime)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `${MEMBER_GRANT_TOO_LONG}: ${maxLifetime}s`,
    })
  }

  assertNonExpired({ payload, atTime: time })
  assertValidNotBefore({ payload: payload as { nbf?: number }, atTime: time })
  assertValidIssuedAt({ payload, atTime: time })
  await assertAudienceNotRevoked(payload, options)
}
