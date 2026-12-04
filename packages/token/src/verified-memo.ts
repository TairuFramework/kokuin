import { equalBytes } from '@sozai/bytes'

import type { SignatureAlgorithm } from './schemas.js'
import type { Verifier } from './verifier.js'

export const VERIFIED_MEMO_SIZE = 8192

export const VERIFIED_MEMO_MAX_MESSAGE_BYTES = 16 * 1024

export const VERIFIED_MEMO_MAX_TOTAL_BYTES = 8 * 1024 * 1024

const verified = new Map<string, Uint8Array>()
let totalBytes = 0
let nextScope = 0
const scopes = new WeakMap<Verifier, number>()

function bytesKey(bytes: Uint8Array): string {
  let out = ''
  for (const byte of bytes) {
    out += String.fromCharCode(byte)
  }
  return out
}

function memoKey(alg: SignatureAlgorithm, signature: Uint8Array, publicKey: Uint8Array): string {
  return `${alg}:${publicKey.length}:${bytesKey(publicKey)}${bytesKey(signature)}`
}

function remember(key: string, message: Uint8Array): void {
  const previous = verified.get(key)
  if (previous !== undefined) {
    verified.delete(key)
    totalBytes -= previous.length
  }
  verified.set(key, message)
  totalBytes += message.length
  while (verified.size > VERIFIED_MEMO_SIZE || totalBytes > VERIFIED_MEMO_MAX_TOTAL_BYTES) {
    const oldest = verified.entries().next().value
    if (oldest === undefined) break
    verified.delete(oldest[0])
    totalBytes -= oldest[1].length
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
    const key = cacheable ? `${scope}:${memoKey(alg, signature, publicKey)}` : undefined
    if (key !== undefined) {
      const known = verified.get(key)
      if (known !== undefined && equalBytes(known, message)) {
        verified.delete(key)
        verified.set(key, known)
        return true
      }
    }
    const result = verify({ signature, message, publicKey })
    if (key === undefined) return result
    if (result instanceof Promise) {
      const copy = new Uint8Array(message)
      return result.then((ok) => {
        if (ok === true) remember(key, copy)
        return ok
      })
    }
    if (result === true) remember(key, new Uint8Array(message))
    return result
  }
}

export function verifiedSignatureMemoSize(): number {
  return verified.size
}
