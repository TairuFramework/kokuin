import { TokenErrors } from './error-registry.js'

export function now(): number {
  return Math.floor(Date.now() / 1000)
}

export type TimeValidationOptions = {
  atTime?: number
  clockTolerance?: number
}

export type TimeClaimsPayload = {
  exp?: number
  nbf?: number
  iat?: number
}

export type AssertTimeClaimsValidParams = { payload: TimeClaimsPayload } & TimeValidationOptions

function assertTimeClaim(value: unknown, name: string): void {
  if (value != null && typeof value !== 'number') {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: `Invalid token: ${name} must be a number`,
    })
  }
}

export function assertTimeClaimsValid({ payload, ...options }: AssertTimeClaimsValidParams): void {
  const time = options.atTime ?? now()
  const tolerance = options.clockTolerance ?? 0
  assertTimeClaim(payload.exp, 'exp')
  assertTimeClaim(payload.nbf, 'nbf')

  if (payload.exp != null && payload.exp + tolerance < time) {
    throw TokenErrors.create('TOKEN_EXPIRED', { message: 'Token expired' })
  }

  if (payload.nbf != null && payload.nbf - tolerance > time) {
    throw TokenErrors.create('TOKEN_NOT_YET_VALID', { message: 'Token not yet valid' })
  }
}
