import { defineErrors } from '@sozai/error'

export const ControllerErrors = defineErrors('KK', {
  CONTROLLER_LOG_FORKED: 'conflict',
  CONTROLLER_LOG_NOT_AUTHORITATIVE: 'conflict',
  CONTROLLER_LOG_DETACHED: 'conflict',
  CONTROLLER_LOG_TOO_LARGE: 'invalid',
  CONTROLLER_UNKNOWN: 'unavailable',
})
