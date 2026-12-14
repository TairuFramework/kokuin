import { LRUCache } from '@sozai/cache'
import { canonicalStringify } from '@sozai/json'

import { normalizeDID, readDIDKey } from './did.js'
import { encodeMultibase, multihashSHA256 } from './multibase.js'
import { decodePeer4, getPeer4ShortForm, isPeer4 } from './peer4.js'

export type DocumentDeniedParams = { deny: ReadonlySet<string>; did: string }

const encoder = new TextEncoder()
const targets = new LRUCache<string, ReadonlySet<string> | null>({ maxEntries: 64 })

function keyTarget(key: string): string {
  return `#${encodeMultibase(multihashSHA256(encoder.encode(canonicalStringify(key))))}`
}

function documentTargets(did: string): ReadonlySet<string> | null {
  const known = targets.get(did)
  if (known !== undefined) return known
  let result: ReadonlySet<string> | null
  try {
    if (did.startsWith('did:key:')) {
      readDIDKey({ did })
      result = new Set([keyTarget(did.slice('did:key:'.length))])
    } else if (isPeer4(did) && did !== getPeer4ShortForm(did)) {
      const { doc } = decodePeer4({ longForm: did })
      result = new Set(
        doc.verificationMethod?.map((method) => keyTarget(method.publicKeyMultibase)),
      )
    } else {
      result = new Set()
    }
  } catch {
    result = null
  }
  targets.set(did, result)
  return result
}

export function documentDenied({ deny, did }: DocumentDeniedParams): boolean {
  const canonical = normalizeDID(did)
  for (const entry of deny) {
    if (entry.startsWith('did:') && normalizeDID(entry) === canonical) return true
  }
  if (isPeer4(did) && did === getPeer4ShortForm(did)) {
    return [...deny].some((entry) => entry.startsWith('#'))
  }
  const keys = documentTargets(did)
  if (keys === null) return true
  for (const key of keys) {
    if (deny.has(key)) return true
  }
  return false
}
