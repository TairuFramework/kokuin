import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes, equalBytes } from '@sozai/bytes'

import { DEFAULT_MAX_DOC_SIZE, JSON_MULTICODEC } from './peer4-limits.js'

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const BASE58_REVERSE = new Int8Array(128).fill(-1)
for (let index = 0; index < ALPHABET.length; index++) {
  BASE58_REVERSE[ALPHABET.charCodeAt(index)] = index
}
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

  const chunks: Array<number> = []
  let chunk = 0
  let chunkSize = 0
  for (let index = zeros; index < text.length; index++) {
    const code = text.charCodeAt(index)
    const digit = code < BASE58_REVERSE.length ? (BASE58_REVERSE[code] ?? -1) : -1
    if (digit < 0) {
      const letter = String.fromCodePoint(text.codePointAt(index) ?? code)
      throw new Error(`Unknown letter "${letter}". Allowed: ${ALPHABET}`)
    }
    chunk = chunk * 58 + digit
    if (++chunkSize === BASE58_CHUNK_SIZE) {
      chunks.push(chunk)
      chunk = 0
      chunkSize = 0
    }
  }
  if (chunkSize > 0) chunks.push(chunk)
  const lastDigits = chunkSize || BASE58_CHUNK_SIZE
  const powers = new Map<number, bigint>([
    [0, 1n],
    [BASE58_CHUNK_SIZE, BASE58_BIGINT_BASE],
  ])
  function power(length: number): bigint {
    const known = powers.get(length)
    if (known !== undefined) return known
    const half = power(Math.floor(length / 2))
    const value = half * half * (length % 2 === 0 ? 1n : 58n)
    powers.set(length, value)
    return value
  }
  function tree(start: number, end: number): bigint {
    if (start === end) return 0n
    if (end - start === 1) return BigInt(chunks[start] ?? 0)
    const middle = Math.floor((start + end) / 2)
    const lowDigits =
      (end - middle) * BASE58_CHUNK_SIZE -
      (end === chunks.length ? BASE58_CHUNK_SIZE - lastDigits : 0)
    return tree(start, middle) * power(lowDigits) + tree(middle, end)
  }
  let value = tree(0, chunks.length)
  const words: Array<number> = []
  while (value > 0n) {
    words.push(Number(BigInt.asUintN(32, value)))
    value >>= 32n
  }
  const high = words[words.length - 1] ?? 0
  const highBytes = high === 0 ? 0 : Math.ceil((32 - Math.clz32(high)) / 8)
  const size = words.length === 0 ? 0 : (words.length - 1) * 4 + highBytes
  const out = new Uint8Array(zeros + size)
  let end = out.length
  for (const word of words) {
    for (let offset = 0; offset < 4 && end > zeros; offset++) {
      out[--end] = (word >>> (offset * 8)) & 255
    }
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
