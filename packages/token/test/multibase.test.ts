import { describe, expect, it } from 'vitest'

import {
  decodeMultibase,
  encodeMultibase,
  multihashSHA256,
  verifyMultihash,
} from '../src/multibase.js'
import { DEFAULT_MAX_DOC_SIZE } from '../src/peer4-limits.js'
import randomEncoding from './fixtures/base58-random.json' with { type: 'json' }
import largeEncodings from './golden/large-encodings.json' with { type: 'json' }

describe('multibase', () => {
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
