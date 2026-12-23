import { ControllerErrors } from './error-registry.js'
import { LOG_TOO_LARGE } from './log-shape.js'

export const RESET_SEQUENCE = 'reset must restart the sequence'
export const PREVIOUS_DIGEST = 'event does not chain to the previous digest'
export const SEQUENCE_GAP = 'sequence gap'

export function isDetachedFoldReason(reason: string): boolean {
  return reason === RESET_SEQUENCE || reason === PREVIOUS_DIGEST || reason === SEQUENCE_GAP
}

export function foldError(reason: string, message: string): Error {
  if (isDetachedFoldReason(reason))
    return ControllerErrors.create('CONTROLLER_LOG_DETACHED', { message })
  if (reason === LOG_TOO_LARGE)
    return ControllerErrors.create('CONTROLLER_LOG_TOO_LARGE', { message })
  return new Error(message)
}
