import { PEER4_PREFIX } from './peer4-limits.js'

export const CONTROLLER_DID_PREFIX = 'did:kokuin:'
export const KEY_DID_PREFIX = 'did:key:'

export type ControllerDID = `${typeof CONTROLLER_DID_PREFIX}${string}`

export function isControllerDID(did: string): did is ControllerDID {
  return typeof did === 'string' && did.startsWith(CONTROLLER_DID_PREFIX)
}

export function assertControllerDID(did: string): asserts did is ControllerDID {
  if (!isControllerDID(did)) throw new Error('Invalid controller DID')
}

export type KeyDID = `${typeof KEY_DID_PREFIX}${string}`

export function isKeyDID(did: string): did is KeyDID {
  return typeof did === 'string' && did.startsWith(KEY_DID_PREFIX)
}

export function assertKeyDID(did: string): asserts did is KeyDID {
  if (!isKeyDID(did)) throw new Error('Invalid key DID')
}

export type DeviceDID = `${typeof PEER4_PREFIX}${string}`

export function isDeviceDID(did: unknown): did is DeviceDID {
  return typeof did === 'string' && did.startsWith(`${PEER4_PREFIX}z`)
}

export function assertDeviceDID(did: string): asserts did is DeviceDID {
  if (!isDeviceDID(did)) throw new Error('Invalid device DID')
}

export function isShortDeviceDID(did: string): boolean {
  return isDeviceDID(did) && did.indexOf(':', PEER4_PREFIX.length) === -1
}

export function isPeerDID(did: string): boolean {
  return did.startsWith('did:peer:')
}

export function hasDIDPrefix(value: string): boolean {
  return value.startsWith('did:')
}
