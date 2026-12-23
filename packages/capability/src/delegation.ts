import {
  normalizeDID,
  type SignedHeader,
  type SignedPayload,
  TokenErrors,
  verifyToken,
} from '@kokuin/token'

import { assertAudienceNotRevoked } from './audience.js'
import { CapabilityErrors } from './error-registry.js'
import { assertMemberRoot, isMemberClaim } from './member.js'
import { assertValidPattern, hasPermission, isStringOrStringArray } from './patterns.js'
import { type CapabilitySigner, signAuthorityPayload } from './signer.js'
import {
  assertNonExpired,
  assertTimeClaimType,
  assertValidIssuedAt,
  assertValidNotBefore,
  now,
} from './time.js'
import { assertCapabilityToken } from './token.js'
import type {
  CapabilityPayload,
  CapabilityToken,
  CreateCapabilityOptions,
  DelegationChainOptions,
  Permission,
  SignCapabilityPayload,
} from './types.js'

export type CreateCapabilityParams<Payload extends SignCapabilityPayload = SignCapabilityPayload> =
  {
    signer: CapabilitySigner
    payload: Payload
    header?: Record<string, unknown>
    embedLongForm?: boolean
  } & CreateCapabilityOptions

export const DEFAULT_MAX_DELEGATION_DEPTH = 4

const HISTORIC_ISSUANCE = true

function captureOptions<Options extends CreateCapabilityOptions | DelegationChainOptions>(
  options?: Options,
): Options | undefined {
  return options == null ? undefined : { ...options, verifiers: { ...options.verifiers } }
}

function assertExpiryWithinParent(parent: { exp?: number }, child: { exp?: number }): void {
  assertTimeClaimType('exp', parent.exp)
  assertTimeClaimType('exp', child.exp)
  if (parent.exp != null && (child.exp == null || child.exp > parent.exp)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: child expiry exceeds parent capability',
    })
  }
}

export async function createCapability<
  Payload extends SignCapabilityPayload = SignCapabilityPayload,
>({
  signer,
  payload,
  header,
  embedLongForm = true,
  ...options
}: CreateCapabilityParams<Payload>): Promise<
  CapabilityToken<Payload & { iss: string }, SignedHeader>
> {
  const capturedOptions = captureOptions(options)
  const signerID = signer.id

  assertValidPattern(payload.act)
  assertValidPattern(payload.res)

  if (normalizeDID(payload.sub) === normalizeDID(signerID)) {
    return await signAuthorityPayload({
      signer,
      payload,
      header,
      embedLongForm,
      yield: capturedOptions?.yield,
    })
  }

  if (capturedOptions?.member != null) {
    const { member } = capturedOptions
    if (!isMemberClaim(member)) {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: malformed mbr claim',
      })
    }
    if (typeof payload.exp !== 'number' || typeof payload.iat !== 'number') {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: a member grant requires exp and iat',
      })
    }
    if (payload.exp < payload.iat) {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: a member grant expires before it is issued',
      })
    }
    return await signAuthorityPayload({
      signer,
      payload: { ...payload, mbr: { add: member.add, g: member.g } },
      header,
      embedLongForm: true,
      yield: capturedOptions.yield,
    })
  }

  if (capturedOptions?.parentCapability == null) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: parentCapability required when delegating for another subject',
    })
  }

  const parent = await verifyToken<CapabilityPayload>({
    keyPurpose: 'authority',
    token: capturedOptions.parentCapability,
    atTime: capturedOptions.atTime,
    yield: capturedOptions.yield,
    crypto: capturedOptions.crypto,
    cache: capturedOptions.cache,
    resolver: capturedOptions.resolver,
    methods: capturedOptions.methods,
    verifiers: capturedOptions.verifiers,
    historic: HISTORIC_ISSUANCE,
  })
  assertCapabilityToken(parent)

  if (normalizeDID(parent.payload.aud) !== normalizeDID(signerID)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: signer must be the audience of parent capability',
    })
  }

  if (normalizeDID(parent.payload.sub) !== normalizeDID(payload.sub)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: subject mismatch with parent capability',
    })
  }

  assertNonExpired({ payload: parent.payload, atTime: capturedOptions.atTime })
  assertExpiryWithinParent(parent.payload, payload)

  const newPermission: Permission = {
    act: payload.act,
    res: payload.res,
  }
  const parentPermission: Permission = {
    act: parent.payload.act,
    res: parent.payload.res,
  }

  if (!hasPermission({ expected: newPermission, granted: parentPermission })) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: delegated permission exceeds parent capability',
    })
  }

  return await signAuthorityPayload({
    signer,
    payload,
    header,
    embedLongForm: true,
    yield: capturedOptions?.yield,
  })
}

export type AssertValidDelegationParams = {
  from: CapabilityPayload
  to: CapabilityPayload
  atTime?: number
}

export function assertValidDelegation({ atTime, to, from }: AssertValidDelegationParams): void {
  const time = atTime ?? now()
  if (normalizeDID(to.iss) !== normalizeDID(from.aud)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: audience mismatch',
    })
  }
  if (normalizeDID(to.sub) !== normalizeDID(from.sub)) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: subject mismatch',
    })
  }
  assertNonExpired({ payload: from, atTime: time })
  assertValidIssuedAt({ payload: from, atTime: time })
  if (!hasPermission({ expected: to, granted: from })) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: permission mismatch',
    })
  }
}

function presentedGrant(payload: SignedPayload): Permission | undefined {
  const { act, res } = payload as { act?: unknown; res?: unknown }
  if (!isStringOrStringArray(act) || !isStringOrStringArray(res)) {
    return undefined
  }
  return { act, res }
}

function assertTokenLink(link: unknown): asserts link is string {
  if (typeof link !== 'string') {
    throw TokenErrors.create('UNSUPPORTED_TOKEN', { message: 'Unsupported token' })
  }
}

export type CheckDelegationChainParams = {
  payload: CapabilityPayload
  capabilities: Array<string>
} & DelegationChainOptions

export async function checkDelegationChain({
  capabilities,
  payload,
  ...inputOptions
}: CheckDelegationChainParams): Promise<void> {
  const options = captureOptions(inputOptions)
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_DELEGATION_DEPTH
  const atTime = options?.atTime ?? now()

  if (capabilities.length > maxDepth) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `Invalid capability: delegation chain exceeds maximum depth of ${maxDepth}`,
    })
  }

  if (capabilities.length === 0) {
    if (normalizeDID(payload.iss) !== normalizeDID(payload.sub)) {
      if (payload.mbr == null) {
        throw CapabilityErrors.create('INVALID_CAPABILITY', {
          message: 'Invalid capability: issuer should be subject',
        })
      }
      await assertMemberRoot({ ...options, payload, time: atTime })
      return
    }
    await assertAudienceNotRevoked(payload, options)
    assertNonExpired({ payload, atTime })
    assertValidNotBefore({ payload: payload as { nbf?: number }, atTime })
    assertValidIssuedAt({ payload, atTime })
    return
  }

  await assertAudienceNotRevoked(payload, options)

  const [head, ...tail] = capabilities
  if (head === undefined) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: 'Invalid capability: empty delegation chain',
    })
  }
  assertTokenLink(head)
  const next = await verifyToken<CapabilityPayload>({
    keyPurpose: 'authority',
    token: head,
    atTime,
    yield: options?.yield,
    crypto: options?.crypto,
    cache: options?.cache,
    resolver: options?.resolver,
    methods: options?.methods,
    verifiers: options?.verifiers,
    historic: HISTORIC_ISSUANCE,
  })
  assertCapabilityToken(next)
  if (options?.verifyToken != null) {
    await options.verifyToken({ token: next, raw: head, yield: options.yield })
  }
  assertValidDelegation({ from: next.payload, to: payload, atTime })
  assertExpiryWithinParent(next.payload, payload)
  await checkDelegationChain({
    ...options,
    payload: next.payload,
    capabilities: tail,
    atTime,
  })
}

export type CheckCapabilityParams = {
  permission: Permission
  payload: SignedPayload
} & DelegationChainOptions

export async function checkCapability({
  payload,
  permission,
  ...inputOptions
}: CheckCapabilityParams): Promise<void> {
  const options = captureOptions(inputOptions)
  if (payload.sub == null) {
    throw TokenErrors.create('INVALID_PAYLOAD', { message: 'Invalid payload: no subject' })
  }

  const time = options?.atTime ?? now()
  if (normalizeDID(payload.iss) === normalizeDID(payload.sub)) {
    assertNonExpired({ payload, atTime: time })
    assertValidNotBefore({ payload: payload as { nbf?: number }, atTime: time })
    assertValidIssuedAt({ payload: payload as { iat?: number }, atTime: time })
    await assertAudienceNotRevoked(payload, options)

    const p = payload as Record<string, unknown>
    const act = p.act as string | Array<string> | undefined
    const res = p.res as string | Array<string> | undefined

    if (act == null || res == null) {
      throw TokenErrors.create('INVALID_PAYLOAD', {
        message: 'Invalid payload: missing act or res for self-issued token',
      })
    }

    if (!hasPermission({ expected: permission, granted: { act, res } })) {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: permission not granted',
      })
    }

    return
  }

  if (payload.cap == null && (payload as { mbr?: unknown }).mbr != null) {
    const grant = presentedGrant(payload)
    if (grant == null) {
      throw TokenErrors.create('INVALID_PAYLOAD', {
        message: 'Invalid payload: missing act or res for member-issued token',
      })
    }
    if (!hasPermission({ expected: permission, granted: grant })) {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: permission not granted',
      })
    }
    await assertMemberRoot({ ...options, payload: payload as CapabilityPayload, time })
    return
  }

  const grant = presentedGrant(payload)
  if (grant != null) {
    if (!hasPermission({ expected: permission, granted: grant })) {
      throw CapabilityErrors.create('INVALID_CAPABILITY', {
        message: 'Invalid capability: permission not granted',
      })
    }
    assertNonExpired({ payload, atTime: time })
    assertValidNotBefore({ payload: payload as { nbf?: number }, atTime: time })
    assertValidIssuedAt({ payload: payload as { iat?: number }, atTime: time })
  }

  if (payload.cap == null) {
    throw TokenErrors.create('INVALID_PAYLOAD', { message: 'Invalid payload: no capability' })
  }

  const [head, ...tail] = Array.isArray(payload.cap) ? payload.cap : [payload.cap]
  if (head == null) {
    throw TokenErrors.create('INVALID_PAYLOAD', { message: 'Invalid payload: no capability' })
  }
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_DELEGATION_DEPTH
  if (tail.length + 1 > maxDepth) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', {
      message: `Invalid capability: delegation chain exceeds maximum depth of ${maxDepth}`,
    })
  }
  assertTokenLink(head)
  const capability = await verifyToken<CapabilityPayload>({
    keyPurpose: 'authority',
    token: head,
    atTime: time,
    yield: options?.yield,
    crypto: options?.crypto,
    cache: options?.cache,
    resolver: options?.resolver,
    methods: options?.methods,
    verifiers: options?.verifiers,
    historic: HISTORIC_ISSUANCE,
  })
  assertCapabilityToken(capability)
  if (options?.verifyToken != null) {
    await options.verifyToken({ token: capability, raw: head, yield: options.yield })
  }

  if (grant != null) {
    await assertAudienceNotRevoked(payload, options)
  }

  const toCapability = (
    grant == null ? { ...payload, ...permission } : payload
  ) as CapabilityPayload
  assertValidDelegation({ from: capability.payload, to: toCapability, atTime: time })
  if (grant != null) {
    assertExpiryWithinParent(capability.payload, toCapability)
  }
  await checkDelegationChain({
    ...options,
    payload: capability.payload,
    capabilities: tail,
    atTime: time,
  })
}
