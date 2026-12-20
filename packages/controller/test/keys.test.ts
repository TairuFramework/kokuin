import { encodeMultibase, encodePublicKey } from '@kokuin/token'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { describe, expect, test } from 'vitest'

import { decodeKey, tryDecodeKey } from '../src/keys.js'

describe('tagged key encoding', () => {
  const ed = new Uint8Array(32).fill(7)
  const x = xwing.keygen(new Uint8Array(32).fill(9)).publicKey

  test('round-trips an Ed25519 key with its algorithm', () => {
    expect(decodeKey(encodePublicKey({ publicKey: ed, alg: 'EdDSA' }))).toEqual({
      alg: 'EdDSA',
      publicKey: ed,
    })
  })

  test('round-trips an X-Wing key with its algorithm', () => {
    expect(decodeKey(encodePublicKey({ publicKey: x, alg: 'X-Wing' }))).toEqual({
      alg: 'X-Wing',
      publicKey: x,
    })
  })

  test('the same bytes under two algorithms encode differently', () => {
    expect(encodePublicKey({ publicKey: ed, alg: 'EdDSA' })).not.toBe(
      encodePublicKey({ publicKey: ed, alg: 'X-Wing' }),
    )
  })

  test('rejects an unknown multicodec rather than guessing by length', () => {
    const unknown = encodeMultibase(new Uint8Array([0x99, 0x01, ...ed]))
    expect(tryDecodeKey(unknown)).toBeUndefined()
    expect(() => decodeKey(unknown)).toThrow(/Unrecognised key encoding/)
  })

  test('rejects a bare untagged key of the right length', () => {
    expect(tryDecodeKey(encodeMultibase(ed))).toBeUndefined()
  })

  test('tryDecodeKey is total where decodeKey throws', () => {
    expect(tryDecodeKey('not-multibase')).toBeUndefined()
    expect(() => decodeKey('not-multibase')).toThrow()
  })

  test('rejects a bare untagged key whose first two bytes coincide with a codec prefix', () => {
    const collision = encodeMultibase(new Uint8Array([0xed, 0x01, ...new Uint8Array(30).fill(1)]))
    expect(tryDecodeKey(collision)).toBeUndefined()
    expect(() => decodeKey(collision)).toThrow(/Unrecognised key encoding/)
  })

  test('rejects a correctly-tagged key with a truncated payload', () => {
    const truncated = encodeMultibase(new Uint8Array([0xec, 0x01, 0x00]))
    expect(tryDecodeKey(truncated)).toBeUndefined()
    expect(() => decodeKey(truncated)).toThrow(/Unrecognised key encoding/)
  })
})
