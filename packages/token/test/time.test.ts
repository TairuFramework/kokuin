import { describe, expect, test } from 'vitest'

import { assertTimeClaimsValid, now } from '../src/time.js'

describe('now()', () => {
  test('returns current time in seconds', () => {
    const before = Math.floor(Date.now() / 1000)
    const result = now()
    const after = Math.floor(Date.now() / 1000)
    expect(result).toBeGreaterThanOrEqual(before)
    expect(result).toBeLessThanOrEqual(after)
  })
})

describe('assertTimeClaimsValid()', () => {
  const fixedTime = 1700000000

  describe('exp (expiration) claim', () => {
    test('accepts token without exp claim', () => {
      expect(() => assertTimeClaimsValid({ payload: {}, atTime: fixedTime })).not.toThrow()
    })

    test('accepts token with future exp', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { exp: fixedTime + 3600 },
          atTime: fixedTime,
        })
      }).not.toThrow()
    })

    test('accepts token with exp equal to current time', () => {
      expect(() =>
        assertTimeClaimsValid({ payload: { exp: fixedTime }, atTime: fixedTime }),
      ).not.toThrow()
    })

    test('rejects token with past exp', () => {
      expect(() =>
        assertTimeClaimsValid({ payload: { exp: fixedTime - 1 }, atTime: fixedTime }),
      ).toThrow('Token expired')
    })

    test('respects clockTolerance for exp', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { exp: fixedTime - 5 },
          atTime: fixedTime,
          clockTolerance: 10,
        })
      }).not.toThrow()

      expect(() => {
        return assertTimeClaimsValid({
          payload: { exp: fixedTime - 15 },
          atTime: fixedTime,
          clockTolerance: 10,
        })
      }).toThrow('Token expired')
    })
  })

  describe('nbf (not before) claim', () => {
    test('accepts token without nbf claim', () => {
      expect(() => assertTimeClaimsValid({ payload: {}, atTime: fixedTime })).not.toThrow()
    })

    test('accepts token with past nbf', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { nbf: fixedTime - 3600 },
          atTime: fixedTime,
        })
      }).not.toThrow()
    })

    test('accepts token with nbf equal to current time', () => {
      expect(() =>
        assertTimeClaimsValid({ payload: { nbf: fixedTime }, atTime: fixedTime }),
      ).not.toThrow()
    })

    test('rejects token with future nbf', () => {
      expect(() =>
        assertTimeClaimsValid({ payload: { nbf: fixedTime + 1 }, atTime: fixedTime }),
      ).toThrow('Token not yet valid')
    })

    test('respects clockTolerance for nbf', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { nbf: fixedTime + 5 },
          atTime: fixedTime,
          clockTolerance: 10,
        })
      }).not.toThrow()

      expect(() => {
        return assertTimeClaimsValid({
          payload: { nbf: fixedTime + 15 },
          atTime: fixedTime,
          clockTolerance: 10,
        })
      }).toThrow('Token not yet valid')
    })
  })

  describe('combined claims', () => {
    test('validates both exp and nbf', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { nbf: fixedTime - 100, exp: fixedTime + 100 },
          atTime: fixedTime,
        })
      }).not.toThrow()
    })

    test('exp failure takes precedence', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { nbf: fixedTime - 100, exp: fixedTime - 1 },
          atTime: fixedTime,
        })
      }).toThrow('Token expired')
    })

    test('iat claim is ignored (informational only)', () => {
      expect(() => {
        return assertTimeClaimsValid({
          payload: { iat: fixedTime + 1000 },
          atTime: fixedTime,
        })
      }).not.toThrow()
    })
  })

  describe('uses current time by default', () => {
    test('uses now() when atTime not provided', () => {
      const futureExp = now() + 3600
      expect(() => assertTimeClaimsValid({ payload: { exp: futureExp } })).not.toThrow()

      const pastExp = now() - 3600
      expect(() => assertTimeClaimsValid({ payload: { exp: pastExp } })).toThrow('Token expired')
    })
  })
})
