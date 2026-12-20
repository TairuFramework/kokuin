import { blake3 } from '@noble/hashes/blake3.js'
import { fromUTF } from '@sozai/codec'

import type { SignatureAlgorithm } from './schemas.js'
import type { Verifier } from './verifier.js'

export const VERIFIED_MEMO_SIZE = 8192

export const VERIFIED_MEMO_MAX_MESSAGE_BYTES = 16 * 1024

export const VERIFIED_MEMO_MAX_TOTAL_BYTES = 8 * 1024 * 1024

const verified = new Set<string>()
const ENTRY_BYTES = 64
let nextScope = 0
const scopes = new WeakMap<Verifier, number>()

function memoKey(parts: Array<Uint8Array>): string {
  const hash = blake3.create()
  for (const part of parts) {
    const length = new Uint8Array(4)
    new DataView(length.buffer).setUint32(0, part.length)
    hash.update(length).update(part)
  }
  return String.fromCharCode(...hash.digest())
}

function remember(key: string): void {
  verified.delete(key)
  verified.add(key)
  while (
    verified.size > VERIFIED_MEMO_SIZE ||
    verified.size * ENTRY_BYTES > VERIFIED_MEMO_MAX_TOTAL_BYTES
  ) {
    const oldest = verified.values().next().value
    if (oldest === undefined) break
    verified.delete(oldest)
  }
}

export function memoizeVerifier(alg: SignatureAlgorithm, verify: Verifier): Verifier {
  let scope = scopes.get(verify)
  if (scope === undefined) {
    scope = nextScope++
    scopes.set(verify, scope)
  }
  return ({ signature: inputSignature, message: inputMessage, publicKey: inputPublicKey }) => {
    const signature = new Uint8Array(inputSignature)
    const message = new Uint8Array(inputMessage)
    const publicKey = new Uint8Array(inputPublicKey)
    const cacheable = message.length <= VERIFIED_MEMO_MAX_MESSAGE_BYTES
    const key = cacheable
      ? memoKey([fromUTF(String(scope)), fromUTF(alg), publicKey, signature, message])
      : undefined
    if (key !== undefined && verified.has(key)) {
      remember(key)
      return true
    }
    const result = verify({ signature, message, publicKey })
    if (key === undefined) return result
    if (result instanceof Promise) {
      return result.then((ok) => {
        if (ok === true) remember(key)
        return ok
      })
    }
    if (result === true) remember(key)
    return result
  }
}

export function verifiedSignatureMemoSize(): number {
  return verified.size
}
