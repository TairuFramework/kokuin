import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes, equalBytes } from '@sozai/bytes'

import { DEFAULT_MAX_DOC_SIZE, JSON_MULTICODEC } from './peer4-limits.js'

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const MAX_ENCODE_BYTES = DEFAULT_MAX_DOC_SIZE + JSON_MULTICODEC.length
const MAX_DECODE_CHARS = Math.ceil((MAX_ENCODE_BYTES * 138) / 100)

const BASE58_CHUNK_SIZE = 9
const BASE58_BASE = 58 ** BASE58_CHUNK_SIZE
const BASE58_BIGINT_BASE = BigInt(BASE58_BASE)
const BASE58_POWERS = [BASE58_BIGINT_BASE]
for (let power = BASE58_BIGINT_BASE; power < 1n << BigInt(MAX_ENCODE_BYTES * 8); ) {
  power *= power
  BASE58_POWERS.push(power)
}

const MULTIBASE_BASE58BTC = 'z'
const MULTIHASH_SHA256_CODE = 0x12
const MULTIHASH_SHA256_LENGTH = 0x20

function encodeBase58Chunk(value: bigint, level: number): string {
  const divisor = BASE58_POWERS[level - 1]
  if (divisor === undefined) {
    let remainder = Number(value)
    let chunk = ''
    while (remainder > 0) {
      chunk = ALPHABET[remainder % 58] + chunk
      remainder = Math.floor(remainder / 58)
    }
    return chunk.padStart(BASE58_CHUNK_SIZE, '1')
  }
  const high = value / divisor
  return encodeBase58Chunk(high, level - 1) + encodeBase58Chunk(value - high * divisor, level - 1)
}

function base58Encode(bytes: Uint8Array): string {
  if (bytes.length > MAX_ENCODE_BYTES) throw new Error('invalid length')

  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++

  let hex = ''
  for (const byte of bytes.subarray(zeros)) {
    hex += byte.toString(16).padStart(2, '0')
  }
  if (hex.length === 0) return '1'.repeat(zeros)

  const value = BigInt(`0x${hex}`)
  let level = 0
  for (const power of BASE58_POWERS) {
    if (value < power) break
    level++
  }

  return '1'.repeat(zeros) + encodeBase58Chunk(value, level).replace(/^1+/, '')
}

function base58Decode(text: string): Uint8Array {
  if (text.length > MAX_DECODE_CHARS) throw new Error('invalid length')

  let zeros = 0
  while (zeros < text.length && text[zeros] === '1') zeros++

  let value = 0n
  let chunk = 0
  let chunkSize = 0
  for (const letter of text.slice(zeros)) {
    const digit = ALPHABET.indexOf(letter)
    if (digit === -1) throw new Error(`Unknown letter "${letter}". Allowed: ${ALPHABET}`)
    chunk = chunk * 58 + digit
    chunkSize++
    if (chunkSize === BASE58_CHUNK_SIZE) {
      value = value * BASE58_BIGINT_BASE + BigInt(chunk)
      chunk = 0
      chunkSize = 0
    }
  }
  if (chunkSize > 0) value = value * BigInt(58 ** chunkSize) + BigInt(chunk)

  const hex = value === 0n ? '' : value.toString(16)
  const size = Math.ceil(hex.length / 2)
  const out = new Uint8Array(zeros + size)
  const padded = hex.padStart(size * 2, '0')
  for (let index = 0; index < size; index++) {
    out[zeros + index] = Number.parseInt(padded.slice(index * 2, index * 2 + 2), 16)
  }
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
