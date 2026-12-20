import { describe, expect, it } from 'vitest'

import {
  decodeMultibase,
  encodeMultibase,
  multihashSHA256,
  verifyMultihash,
} from '../src/multibase.js'
import { clearPeer4DecodeMemo, decodePeer4 } from '../src/peer4.js'
import { DEFAULT_MAX_DOC_SIZE } from '../src/peer4-limits.js'
import randomEncoding from './fixtures/base58-random.json' with { type: 'json' }
import peerForms from './fixtures/peer4-long-forms.json' with { type: 'json' }
import largeEncodings from './golden/large-encodings.json' with { type: 'json' }

const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

const CHUNK = 58n ** 9n

function referenceEncode(bytes: Uint8Array): string {
  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++
  let value = BigInt(`0x0${Buffer.from(bytes).toString('hex')}`)
  const digits: Array<string> = []
  while (value > 0n) {
    let chunk = Number(value % CHUNK)
    value /= CHUNK
    for (let index = 0; index < 9 && (value > 0n || chunk > 0); index++) {
      digits.push(alphabet[chunk % 58] as string)
      chunk = Math.floor(chunk / 58)
    }
  }
  return `z${'1'.repeat(zeros)}${digits.reverse().join('')}`
}

function referenceDecode(encoded: string): Uint8Array {
  let zeros = 0
  while (encoded[zeros + 1] === '1') zeros++
  let value = 0n
  for (const letter of encoded.slice(1)) value = value * 58n + BigInt(alphabet.indexOf(letter))
  const hex = value === 0n ? '' : value.toString(16)
  const bytes = Buffer.from(hex.padStart(hex.length + (hex.length % 2), '0'), 'hex')
  return new Uint8Array([...new Array<number>(zeros).fill(0), ...bytes])
}

describe('multibase', () => {
  it('matches BigInt references for seeded lengths through 5000 bytes and leading zeros', () => {
    let seed = 0x5eed58
    function random(): number {
      seed ^= seed << 13
      seed ^= seed >>> 17
      seed ^= seed << 5
      return seed >>> 0
    }
    const lengths = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 16, 17, 31, 32, 33, 4756, 5000]
    for (let index = 0; index < 64; index++) lengths.push(random() % 5001)
    for (const length of lengths) {
      const bytes = Uint8Array.from({ length }, () => random() & 255)
      bytes.fill(0, 0, Math.min(length, random() % 33))
      const encoded = referenceEncode(bytes)
      expect(encodeMultibase(bytes)).toBe(encoded)
      expect(decodeMultibase(encoded)).toEqual(bytes)
    }
  })

  it('preserves partial high words and zero-prefixed words after leading zeros', () => {
    for (const length of [1, 2, 3, 5, 6, 7, 9, 10, 11]) {
      for (const high of [1, 127, 128, 255]) {
        const bytes = new Uint8Array(3 + length)
        bytes[3] = high
        bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) | 1
        const encoded = referenceEncode(bytes)
        expect(encoded.startsWith('z111')).toBe(true)
        expect(decodeMultibase(encoded)).toEqual(bytes)
      }
    }
  })

  it('matches the shared Rust 4756-byte multi-key document and 6557-character long form', () => {
    const fixture = peerForms[0]
    if (fixture == null) throw new Error('Missing canonical peer fixture')
    expect(fixture.longForm.length).toBe(6557)
    const encodedDoc = fixture.longForm.slice(fixture.longForm.lastIndexOf(':') + 1)
    const tagged = referenceDecode(encodedDoc)
    expect(tagged.length).toBe(4758)
    expect(encodeMultibase(tagged)).toBe(encodedDoc)
    expect(decodeMultibase(encodedDoc)).toEqual(tagged)
    clearPeer4DecodeMemo()
    expect(decodePeer4({ longForm: fixture.longForm }).doc).toEqual(
      JSON.parse(new TextDecoder().decode(tagged.subarray(2))),
    )
  })

  it.each(['0', 'O', 'I', 'l', ' ', '\n', 'é', '😀'])(
    'preserves the invalid letter error for %j after a leading zero and chunk',
    (letter) => {
      expect(() => decodeMultibase(`z1123456789ABCDEFG${letter}`)).toThrow(
        new Error(`Unknown letter "${letter}". Allowed: ${alphabet}`),
      )
    },
  )

  it('matches the maximum-input golden vector and round-trips it', () => {
    const bytes = new Uint8Array(DEFAULT_MAX_DOC_SIZE + 2).fill(255)
    const encoded = encodeMultibase(bytes)
    expect(decodeMultibase(encoded)).toEqual(bytes)
    expect(encoded).toBe(largeEncodings.cases[0]?.expected)
  })

  it('rejects input one byte above the encode cap', () => {
    expect(() => encodeMultibase(new Uint8Array(DEFAULT_MAX_DOC_SIZE + 3))).toThrow(
      new Error('invalid length'),
    )
  })

  it('accepts the decode character cap and rejects one character above it', () => {
    expect(decodeMultibase(`z${'1'.repeat(Math.ceil((DEFAULT_MAX_DOC_SIZE + 2) * 1.38))}`)).toEqual(
      new Uint8Array(Math.ceil((DEFAULT_MAX_DOC_SIZE + 2) * 1.38)),
    )
    expect(() =>
      decodeMultibase(`z${'1'.repeat(Math.ceil((DEFAULT_MAX_DOC_SIZE + 2) * 1.38) + 1)}`),
    ).toThrow(new Error('invalid length'))
  })

  it('matches the previous encoding of random maximum-sized input', () => {
    const bytes = new Uint8Array(Buffer.from(randomEncoding.hex, 'hex'))
    expect(encodeMultibase(bytes)).toBe(randomEncoding.encoded)
    expect(decodeMultibase(randomEncoding.encoded)).toEqual(bytes)
  })

  it.each([
    { values: [], encoded: 'z' },
    { values: [0], encoded: 'z1' },
    { values: [0, 0, 0], encoded: 'z111' },
    { values: [0, 0, 1, 2, 255], encoded: 'z11LiA' },
  ])('matches fixed encodings with leading zeros: $values', ({ values, encoded }) => {
    const bytes = new Uint8Array(values)
    expect(encodeMultibase(bytes)).toBe(encoded)
    expect(decodeMultibase(encoded)).toEqual(bytes)
  })

  it('matches the hello world vector and rejects invalid letters', () => {
    expect(encodeMultibase(new TextEncoder().encode('hello world'))).toBe('zStV1DL6CwTryKyV')
    expect(() => decodeMultibase('z0')).toThrow(
      'Unknown letter "0". Allowed: 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz',
    )
  })

  it('round-trips bytes through base58btc multibase', () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 5])
    const encoded = encodeMultibase(bytes)
    expect(encoded.startsWith('z')).toBe(true)
    expect(decodeMultibase(encoded)).toEqual(bytes)
  })

  it('rejects non-z prefixes', () => {
    expect(() => decodeMultibase('mAAAA')).toThrow(/Unsupported multibase prefix/)
  })

  it('rejects empty string', () => {
    expect(() => decodeMultibase('')).toThrow(/Invalid multibase encoding/)
  })
})

describe('multihash SHA-256', () => {
  it('produces 0x12 0x20 prefix + 32-byte digest', () => {
    const mh = multihashSHA256(new Uint8Array([1, 2, 3]))
    expect(mh.length).toBe(34)
    expect(mh[0]).toBe(0x12)
    expect(mh[1]).toBe(0x20)
  })

  it('verifies a valid multihash against original bytes', () => {
    const bytes = new TextEncoder().encode('hello')
    const mh = multihashSHA256(bytes)
    expect(verifyMultihash({ multihash: mh, bytes })).toBe(true)
  })

  it('rejects a multihash that does not match the bytes', () => {
    const bytes = new TextEncoder().encode('hello')
    const mh = multihashSHA256(new TextEncoder().encode('world'))
    expect(verifyMultihash({ multihash: mh, bytes })).toBe(false)
  })

  it('rejects a multihash with wrong function code', () => {
    const bytes = new TextEncoder().encode('hello')
    const mh = multihashSHA256(bytes)
    mh[0] = 0x13
    expect(verifyMultihash({ multihash: mh, bytes })).toBe(false)
  })

  it('rejects a multihash with wrong length byte', () => {
    const bytes = new TextEncoder().encode('hello')
    const mh = multihashSHA256(bytes)
    mh[1] = 0x10
    expect(verifyMultihash({ multihash: mh, bytes })).toBe(false)
  })
})
