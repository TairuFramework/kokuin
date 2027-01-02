import { defineErrors } from '@sozai/error'

export const ControllerErrors = defineErrors('KK', {
  CONTROLLER_LOG_FORKED: 'conflict',
  CONTROLLER_LOG_NOT_AUTHORITATIVE: 'conflict',
  CONTROLLER_LOG_DETACHED: 'conflict',
  CONTROLLER_LOG_TOO_LARGE: 'invalid',
  CONTROLLER_UNKNOWN: 'unavailable',
  CONTROLLER_KEY_MISMATCH: 'invalid',
  CONTROLLER_IDENTITY_ENDED: 'invalid',
  INVALID_DERIVATION_INDEX: 'invalid',
  INVALID_DERIVATION_PATH: 'invalid',
  UNSUPPORTED_DERIVATION_ALGORITHM: 'invalid',
  INVALID_EPOCH_EVENT: 'invalid',
  SIGNING_PROVIDER_FAILED: 'internal',
})
