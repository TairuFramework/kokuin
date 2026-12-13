import type { EpochEvent } from './epoch-events.js'
import type { SignedEvent } from './events.js'
import { hasOnlyWireFields } from './wire-fields.js'

export type ControllerLog = { chain: Array<SignedEvent>; events: Array<SignedEvent<EpochEvent>> }

export const LOG_TOO_LARGE = 'controller log exceeds request limits'

export const MALFORMED_LOG = 'malformed log'

export function isControllerLog(value: unknown): value is ControllerLog {
  if (value == null || typeof value !== 'object') {
    return false
  }
  const log = value as Partial<Record<keyof ControllerLog, unknown>>
  return (
    Object.keys(value).every((key) => key === 'chain' || key === 'events') &&
    Array.isArray(log.chain) &&
    Array.isArray(log.events) &&
    log.chain.every(hasOnlyWireFields) &&
    log.events.every(hasOnlyWireFields)
  )
}
