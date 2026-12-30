import { ed25519 } from '@noble/curves/ed25519.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { LRUCache } from '@sozai/cache'

function strictPoint(bytes: Uint8Array): boolean {
  const point = ed25519.Point.fromBytes(bytes, false)
  return !point.isSmallOrder() && point.isTorsionFree()
}

const PUBLIC_KEY_CACHE_LIMIT = 256
const publicKeyValidation = new LRUCache<string, boolean>({ maxEntries: PUBLIC_KEY_CACHE_LIMIT })

export function strictPublicKey(bytes: Uint8Array): boolean {
  const key = bytesToHex(bytes)
  const cached = publicKeyValidation.get(key)
  if (cached !== undefined) return cached
  let valid: boolean
  try {
    valid = strictPoint(bytes)
  } catch {
    valid = false
  }
  publicKeyValidation.set(key, valid)
  return valid
}

export type StrictEd25519VerifyParams = {
  signature: Uint8Array
  message: Uint8Array
  publicKey: Uint8Array
}

export function strictEd25519Verify({
  signature,
  message,
  publicKey,
}: StrictEd25519VerifyParams): boolean {
  if (signature.length !== 64 || publicKey.length !== 32) return false
  try {
    return (
      strictPublicKey(publicKey) &&
      strictPoint(signature.subarray(0, 32)) &&
      ed25519.verify(signature, message, publicKey, { zip215: false })
    )
  } catch {
    return false
  }
}
