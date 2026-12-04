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

export function assertTimeClaimsValid({ payload, ...options }: AssertTimeClaimsValidParams): void {
  const time = options.atTime ?? now()
  const tolerance = options.clockTolerance ?? 0

  if (payload.exp != null && payload.exp + tolerance < time) {
    throw new Error('Token expired')
  }

  if (payload.nbf != null && payload.nbf - tolerance > time) {
    throw new Error('Token not yet valid')
  }
}
