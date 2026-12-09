import { describe, expect, test } from 'vitest'

import { derivePrivateKey, resolveDerivationPath } from '../src/derivation.js'

const DEFAULT_BASE_PATH = "44'/876'"

describe('resolveDerivationPath()', () => {
  test('resolves numeric index to full path', () => {
    expect(resolveDerivationPath({ keyID: '2', basePath: DEFAULT_BASE_PATH })).toBe("m/44'/876'/2'")
  })

  test('resolves string index to full hardened path', () => {
    expect(resolveDerivationPath({ keyID: '5', basePath: DEFAULT_BASE_PATH })).toBe("m/44'/876'/5'")
  })

  test('passes through full path unchanged', () => {
    expect(resolveDerivationPath({ keyID: "m/44'/876'/2'", basePath: DEFAULT_BASE_PATH })).toBe(
      "m/44'/876'/2'",
    )
  })

  test('throws for invalid keyID', () => {
    expect(() => resolveDerivationPath({ keyID: 'abc', basePath: DEFAULT_BASE_PATH })).toThrow()
  })

  test('rejects a non-hardened segment — SLIP-0010 ed25519 has no public derivation', () => {
    expect(() => resolveDerivationPath({ keyID: "m/44'/876/2'" })).toThrow(/hardened/)
    expect(() => resolveDerivationPath({ keyID: "m/44'/876'/0" })).toThrow(/hardened/)
    expect(() => resolveDerivationPath({ keyID: 'm/2' })).toThrow(/hardened/)
  })

  test('accepts hardened segments with either notation', () => {
    expect(resolveDerivationPath({ keyID: "m/44'/876'/2'" })).toBe("m/44'/876'/2'")
    expect(resolveDerivationPath({ keyID: 'm/44h/876h/2h' })).toBe('m/44h/876h/2h')
  })

  test('rejects the bare master path', () => {
    expect(() => resolveDerivationPath({ keyID: 'm' })).toThrow(
      /reserved for controller derivation/,
    )
  })
})

describe('derivePrivateKey()', () => {
  const seed = Uint8Array.from(
    ('000102030405060708090a0b0c0d0e0f'.match(/.{2}/g) ?? []).map((b) => Number.parseInt(b, 16)),
  )

  test('derives master key from seed', () => {
    const key = derivePrivateKey({ seed, path: 'm' })
    expect(key).toBeInstanceOf(Uint8Array)
    expect(key.length).toBe(32)
  })

  test('derives child key at path', () => {
    const key = derivePrivateKey({ seed, path: "m/2'" })
    expect(key).toBeInstanceOf(Uint8Array)
    expect(key.length).toBe(32)
  })

  test('same seed + path produces same key', () => {
    const a = derivePrivateKey({ seed, path: "m/44'/876'/2'" })
    const b = derivePrivateKey({ seed, path: "m/44'/876'/2'" })
    expect(a).toEqual(b)
  })

  test('different paths produce different keys', () => {
    const a = derivePrivateKey({ seed, path: "m/44'/876'/2'" })
    const b = derivePrivateKey({ seed, path: "m/44'/876'/3'" })
    expect(a).not.toEqual(b)
  })
})
