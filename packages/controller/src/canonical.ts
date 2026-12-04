import { decodeMultibase, encodeMultibase, multihashSHA256, verifyMultihash } from '@kokuin/token'
import { canonicalize } from '@sozai/json'

const encoder = new TextEncoder()

export const MAX_CANONICAL_DEPTH = 64

export type WithinCanonicalDepthParams = { value: unknown; depth?: number }

export function withinCanonicalDepth({ depth = 1, value }: WithinCanonicalDepthParams): boolean {
  if (depth > MAX_CANONICAL_DEPTH) {
    return false
  }
  if (value == null || typeof value !== 'object') {
    return true
  }
  const entries = Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)
  return entries.every((entry) => withinCanonicalDepth({ value: entry, depth: depth + 1 }))
}

export type IsCanonicalizableParams = { value: unknown; depth?: number }

export function isCanonicalizable({ depth = 1, value }: IsCanonicalizableParams): boolean {
  if (depth > MAX_CANONICAL_DEPTH) {
    return false
  }
  if (value === null) {
    return true
  }
  if (typeof value === 'number') {
    return Number.isFinite(value)
  }
  if (typeof value === 'string' || typeof value === 'boolean') {
    return true
  }
  if (Array.isArray(value)) {
    return value.every((entry) => isCanonicalizable({ value: entry, depth: depth + 1 }))
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value)
    if (proto !== Object.prototype && proto !== null) {
      return false
    }
    return Object.values(value as Record<string, unknown>).every(
      (entry) => entry === undefined || isCanonicalizable({ value: entry, depth: depth + 1 }),
    )
  }
  return false
}

export function canonicalBytes(value: unknown): Uint8Array {
  if (!isCanonicalizable({ value })) {
    throw new Error(
      'Canonicalization: value is not canonicalizable (non-finite, non-plain, unrepresentable, or ' +
        `nests deeper than ${MAX_CANONICAL_DEPTH})`,
    )
  }
  return encoder.encode(canonicalize(value) as string)
}

export function digestOf(value: unknown): string {
  return encodeMultibase(multihashSHA256(canonicalBytes(value)))
}

export type VerifyDigestParams = { digest: string; value: unknown }

export function verifyDigest({ value, digest }: VerifyDigestParams): boolean {
  let expected: Uint8Array
  try {
    expected = decodeMultibase(digest)
  } catch {
    return false
  }
  if (!isCanonicalizable({ value })) {
    return false
  }
  return verifyMultihash({ multihash: expected, bytes: canonicalBytes(value) })
}
