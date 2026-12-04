export function now(): number {
  return Math.floor(Date.now() / 1000)
}

export const DEFAULT_MAX_DEVICE_LIFETIME_SECONDS = 7 * 24 * 60 * 60

export function assertTimeClaimType(claim: 'exp' | 'nbf' | 'iat', value: unknown): void {
  if (value != null && (typeof value !== 'number' || !Number.isFinite(value))) {
    throw new Error(`Invalid token: ${claim} must be a finite number`)
  }
}

export type AssertNonExpiredParams = { payload: { exp?: number }; atTime?: number }

export function assertNonExpired({ atTime, payload }: AssertNonExpiredParams): void {
  assertTimeClaimType('exp', payload.exp)
  if (payload.exp != null && payload.exp < (atTime ?? now())) {
    throw new Error('Invalid token: expired')
  }
}

export type AssertValidIssuedAtParams = { payload: { iat?: number }; atTime?: number }

export function assertValidIssuedAt({ atTime, payload }: AssertValidIssuedAtParams): void {
  assertTimeClaimType('iat', payload.iat)
  if (payload.iat != null && payload.iat > (atTime ?? now())) {
    throw new Error('Invalid token: issued in the future')
  }
}

export type AssertValidNotBeforeParams = { payload: { nbf?: number }; atTime?: number }

export function assertValidNotBefore({ atTime, payload }: AssertValidNotBeforeParams): void {
  assertTimeClaimType('nbf', payload.nbf)
  if (payload.nbf != null && payload.nbf > (atTime ?? now())) {
    throw new Error('Invalid token: not yet valid')
  }
}

export type DeviceCapabilityPolicyOptions = {
  maxLifetimeSeconds?: number
  now?: number
}

export type AssertDeviceCapabilityPolicyParams = {
  payload: { exp?: number }
} & DeviceCapabilityPolicyOptions

export function assertDeviceCapabilityPolicy({
  payload,
  ...options
}: AssertDeviceCapabilityPolicyParams): void {
  const atTime = options.now ?? now()
  const maxLifetime = options.maxLifetimeSeconds ?? DEFAULT_MAX_DEVICE_LIFETIME_SECONDS
  if (payload.exp == null) {
    throw new Error('CapabilityError.PolicyViolation: device capabilities must set exp')
  }
  assertNonExpired({ payload, atTime })
  if (payload.exp - atTime > maxLifetime) {
    throw new Error(
      `CapabilityError.PolicyViolation: device capability lifetime exceeds ${maxLifetime}s`,
    )
  }
}
