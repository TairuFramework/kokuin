import { defineErrors } from '@sozai/error'

export const CapabilityErrors = defineErrors('KK', {
  INVALID_CAPABILITY: 'invalid',
  DENY_SET_UNAVAILABLE: 'unavailable',
  CAPABILITY_EXPIRED: 'invalid',
  INVALID_PATTERN: 'invalid',
  TOKEN_REVOKED: 'invalid',
})
