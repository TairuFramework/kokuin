import { isVerifiedToken, TokenErrors } from '@kokuin/token'

import { isStringOrStringArray } from './patterns.js'
import type { CapabilityPayload, CapabilityToken } from './types.js'

export function isCapabilityToken<Payload extends CapabilityPayload>(
  token: unknown,
): token is CapabilityToken<Payload> {
  if (!isVerifiedToken(token)) {
    return false
  }

  const payload = token.payload as Record<string, unknown>

  if (typeof payload.iss !== 'string') {
    return false
  }
  if (typeof payload.aud !== 'string') {
    return false
  }
  if (typeof payload.sub !== 'string') {
    return false
  }

  if (!isStringOrStringArray(payload.act)) {
    return false
  }
  if (!isStringOrStringArray(payload.res)) {
    return false
  }

  return true
}

export function assertCapabilityToken<Payload extends CapabilityPayload>(
  token: unknown,
): asserts token is CapabilityToken<Payload> {
  if (!isCapabilityToken(token)) {
    throw TokenErrors.create('INVALID_TOKEN', { message: 'Invalid token: not a capability' })
  }
}
