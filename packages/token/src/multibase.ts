import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes, equalBytes } from '@sozai/bytes'

import { DEFAULT_MAX_DOC_SIZE, JSON_MULTICODEC } from './peer4-limits.js'

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const MAX_ENCODE_BYTES = DEFAULT_MAX_DOC_SIZE + JSON_MULTICODEC.length
const MAX_DECODE_CHARS = Math.ceil((MAX_ENCODE_BYTES * 138) / 100)

const MULTIBASE_BASE58BTC = 'z'
const MULTIHASH_SHA256_CODE = 0x12
const MULTIHASH_SHA256_LENGTH = 0x20

function base58Encode(bytes: Uint8Array): string {
  if (bytes.length > MAX_ENCODE_BYTES) throw new Error('invalid length')

  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++

  const digits: Array<number> = []
  for (const byte of bytes.subarray(zeros)) {
    let carry = byte
    for (const [index, digit] of digits.entries()) {
      carry += digit << 8
      digits[index] = carry % 58
      carry = Math.floor(carry / 58)
    }
    while (carry > 0) {
      digits.push(carry % 58)
      carry = Math.floor(carry / 58)
    }
  }
  return (
    '1'.repeat(zeros) +
    digits
      .reverse()
      .map((digit) => ALPHABET[digit])
      .join('')
  )
}

function base58Decode(text: string): Uint8Array {
  if (text.length > MAX_DECODE_CHARS) throw new Error('invalid length')

  const values: Array<number> = []
  for (const letter of text) {
    const value = ALPHABET.indexOf(letter)
    if (value === -1) throw new Error(`Unknown letter "${letter}". Allowed: ${ALPHABET}`)
    values.push(value)
  }
  let zeros = 0
  while (zeros < values.length && values[zeros] === 0) zeros++

  const bytes: Array<number> = []
  for (const value of values.slice(zeros)) {
    let carry = value
    for (const [index, byte] of bytes.entries()) {
      carry += byte * 58
      bytes[index] = carry & 0xff
      carry >>= 8
    }
    while (carry > 0) {
      bytes.push(carry & 0xff)
      carry >>= 8
    }
  }
  const out = new Uint8Array(zeros + bytes.length)
  out.set(bytes.reverse(), zeros)
  return out
}

export function encodeMultibase(bytes: Uint8Array): string {
  return MULTIBASE_BASE58BTC + base58Encode(bytes)
}

export function decodeMultibase(value: string): Uint8Array {
  if (value.length === 0) {
    throw new Error('Invalid multibase encoding: empty string')
  }
  const prefix = value[0]
  if (prefix !== MULTIBASE_BASE58BTC) {
    throw new Error(`Unsupported multibase prefix: ${prefix}`)
  }
  return base58Decode(value.slice(1))
}

export function multihashSHA256(bytes: Uint8Array): Uint8Array {
  const digest = sha256(bytes)
  return concatBytes([new Uint8Array([MULTIHASH_SHA256_CODE, MULTIHASH_SHA256_LENGTH]), digest])
}

export type VerifyMultihashParams = { multihash: Uint8Array; bytes: Uint8Array }

export function verifyMultihash({ bytes, multihash }: VerifyMultihashParams): boolean {
  if (multihash.length !== 2 + MULTIHASH_SHA256_LENGTH) return false
  if (multihash[0] !== MULTIHASH_SHA256_CODE) return false
  if (multihash[1] !== MULTIHASH_SHA256_LENGTH) return false
  const expected = sha256(bytes)
  return equalBytes(multihash.subarray(2), expected)
}
