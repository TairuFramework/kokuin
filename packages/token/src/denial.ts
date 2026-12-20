import { LRUCache } from '@sozai/cache'
import { canonicalStringify } from '@sozai/json'

import { normalizeDID, readDIDKey } from './did.js'
import { hasDIDPrefix, isKeyDID, isShortDeviceDID, KEY_DID_PREFIX } from './identifiers.js'
import { encodeMultibase, multihashSHA256 } from './multibase.js'
import { decodePeer4, isDeviceDID } from './peer4.js'
import {
  getPeer4MaxEncodedDocLength,
  PEER4_MAX_HASH_ENCODED,
  PEER4_PREFIX,
} from './peer4-limits.js'
import { didSigningAlgorithms } from './policy.js'

export type DocumentDeniedParams = { deny: ReadonlySet<string>; did: string }

const encoder = new TextEncoder()
const targets = new LRUCache<string, ReadonlySet<string>>({ maxEntries: 64 })

function keyTarget(key: string): string {
  return `#${encodeMultibase(multihashSHA256(encoder.encode(canonicalStringify(key))))}`
}

function documentTargets(did: string): ReadonlySet<string> | null {
  const singleKey = isKeyDID(did)
  if (singleKey) {
    if (did.length > KEY_DID_PREFIX.length + 1 + didSigningAlgorithms.maxEncodedKey) return null
  } else {
    if (!isDeviceDID(did)) return new Set()
    const separator = did.indexOf(':', PEER4_PREFIX.length)
    if (separator === -1) return new Set()
    if (
      separator - PEER4_PREFIX.length > PEER4_MAX_HASH_ENCODED ||
      did.length - separator - 1 > getPeer4MaxEncodedDocLength()
    )
      return null
  }
  const known = targets.get(did)
  if (known !== undefined) return known
  let result: ReadonlySet<string>
  try {
    if (singleKey) {
      readDIDKey({ did })
      result = new Set([keyTarget(did.slice(KEY_DID_PREFIX.length))])
    } else {
      const { doc } = decodePeer4({ longForm: did })
      result = new Set(doc.verificationMethod.map((method) => keyTarget(method.publicKeyMultibase)))
    }
  } catch {
    return null
  }
  targets.set(did, result)
  return result
}

export function documentDenied({ deny, did }: DocumentDeniedParams): boolean {
  const canonical = normalizeDID(did)
  for (const entry of deny) {
    if (hasDIDPrefix(entry) && normalizeDID(entry) === canonical) return true
  }
  if (isShortDeviceDID(did)) {
    return [...deny].some((entry) => entry.startsWith('#'))
  }
  const keys = documentTargets(did)
  if (keys === null) return true
  for (const key of keys) {
    if (deny.has(key)) return true
  }
  return false
}
