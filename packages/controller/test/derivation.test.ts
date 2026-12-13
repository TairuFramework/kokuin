import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import HDKey from 'micro-key-producer/slip10.js'
import { describe, expect, test } from 'vitest'

import {
  agreementPath,
  authorityPath,
  deriveKeyMaterial,
  deriveKeyPair,
  recoveryPath,
} from '../src/derivation.js'

const seed = Uint8Array.from(
  ('000102030405060708090a0b0c0d0e0f'.match(/.{2}/g) ?? []).map((b) => Number.parseInt(b, 16)),
)

describe('paths', () => {
  test('authority sits under the delegable branch', () => {
    expect(authorityPath({ profile: 0, gen: 0, seq: 0 })).toBe("m/44'/876'/0'/0'/0'/0'/0'")
    expect(authorityPath({ profile: 3, gen: 1, seq: 7 })).toBe("m/44'/876'/0'/3'/0'/1'/7'")
  })

  test('key agreement sits under the delegable branch at role 1', () => {
    expect(agreementPath({ profile: 3, gen: 1, seq: 7 })).toBe("m/44'/876'/0'/3'/1'/1'/7'")
  })

  test('recovery sits on the root-retained branch, outside the profile subtree', () => {
    expect(recoveryPath(3)).toBe("m/44'/876'/1'/3'")
  })

  test('the recovery path is not a descendant of the delegable profile subtree', () => {
    expect(recoveryPath(3).startsWith("m/44'/876'/0'/3'")).toBe(false)
  })

  test('rejects a negative or non-integer index', () => {
    expect(() => authorityPath({ profile: -1, gen: 0, seq: 0 })).toThrow(/non-negative integer/)
    expect(() => authorityPath({ profile: 0, gen: 1.5, seq: 0 })).toThrow(/non-negative integer/)
  })
})

describe('deriveKeyMaterial()', () => {
  test('is deterministic for the same seed, path and algorithm', () => {
    const a = deriveKeyMaterial({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const b = deriveKeyMaterial({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    expect(a).toEqual(b)
  })

  test('separates algorithms at the same path', () => {
    const path = authorityPath({ profile: 0, gen: 0, seq: 0 })
    expect(deriveKeyMaterial({ seed, path, alg: 'EdDSA' })).not.toEqual(
      deriveKeyMaterial({ seed, path, alg: 'ML-DSA-65' }),
    )
  })

  test('produces the requested length, so 64-byte algorithms need no path tricks', () => {
    expect(
      deriveKeyMaterial({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
        alg: 'ML-KEM-768',
        length: 64,
      }).length,
    ).toBe(64)
  })

  test('different positions produce different material', () => {
    expect(
      deriveKeyMaterial({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
        alg: 'EdDSA',
      }),
    ).not.toEqual(
      deriveKeyMaterial({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
        alg: 'EdDSA',
      }),
    )
  })
})

describe('deriveKeyPair()', () => {
  test('derives a 32-byte ed25519 keypair', () => {
    const { privateKey, publicKey } = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    expect(privateKey.length).toBe(32)
    expect(publicKey.length).toBe(32)
  })

  test('rejects an algorithm it cannot build a keypair for', () => {
    expect(() =>
      deriveKeyPair({
        seed,
        path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
        alg: 'ML-DSA-65',
      }),
    ).toThrow(/Unsupported/)
  })

  test('derives an X-Wing keypair', () => {
    const { privateKey, publicKey } = deriveKeyPair({
      seed,
      path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'X-Wing',
    })
    expect(privateKey.length).toBe(32)
    expect(publicKey.length).toBe(1216)
  })

  test('the agreement key at a position is unrelated to the authority key at the same position', () => {
    const authority = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    })
    const agreement = deriveKeyPair({
      seed,
      path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'X-Wing',
    })
    expect(agreement.privateKey).not.toEqual(authority.privateKey)
  })
})

test('X-Wing ka seed is HKDF-SHA256 of the agreement node with info did:kokuin/v1|X-Wing', () => {
  const path = agreementPath({ profile: 3, gen: 1, seq: 7 })
  const node = HDKey.fromMasterSeed(seed).derive(path)
  const expected = hkdf(
    sha256,
    node.privateKey,
    undefined,
    new TextEncoder().encode('did:kokuin/v1|X-Wing'),
    32,
  )
  const pair = deriveKeyPair({ seed, path, alg: 'X-Wing' })
  expect(pair.privateKey).toEqual(expected)
  expect(pair.publicKey).toEqual(xwing.keygen(expected).publicKey)
  expect(pair.publicKey).toHaveLength(1216)
})

test('derives 64 bytes with info did:kokuin/v1|ML-DSA-65-Ed25519', () => {
  const path = authorityPath({ profile: 0, gen: 0, seq: 0 })
  const node = HDKey.fromMasterSeed(seed).derive(path)
  const expected = hkdf(
    sha256,
    node.privateKey,
    undefined,
    new TextEncoder().encode('did:kokuin/v1|ML-DSA-65-Ed25519'),
    64,
  )
  const pair = deriveKeyPair({ seed, path, alg: 'ML-DSA-65-Ed25519' })
  expect(pair.privateKey).toEqual(expected)
  expect(Buffer.from(expected).toString('hex')).toBe(
    'cc284df8ef3325fd7eb8de35f6e0eaeaf140116662c6ce829a13212eb16b73aba158e7a48b4e6e90e403bad2c0c9423c715d4513c6c720caacc552cad1302312',
  )
  expect(pair.privateKey).toHaveLength(64)
  expect(pair.publicKey).toHaveLength(1984)
})
