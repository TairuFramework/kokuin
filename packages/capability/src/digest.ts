import { blake3 } from '@noble/hashes/blake3.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

export const CAPABILITY_DIGEST_PATTERN = /^[0-9a-f]{64}$/

export function capabilityDigest(token: string): string {
  return bytesToHex(blake3(utf8ToBytes(token)))
}
