import { describe, expect, test } from 'vitest'

import * as errors from '../src/errors.js'

const constructors: Record<string, () => errors.VaultError> = {
  VaultPinRejected: () => {
    return new errors.VaultPinRejected({
      keyID: 'key',
      options: { attemptsRemaining: 2, retryAfter: 0 },
    })
  },
  VaultSecretRejected: () => new errors.VaultSecretRejected({ kinds: ['passphrase'] }),
  VaultTampered: () => new errors.VaultTampered({ message: 'descriptors altered' }),
  InvalidVaultFactors: () => new errors.InvalidVaultFactors({ reason: 'duplicate pin factor' }),
  NoAvailableFactor: () => new errors.NoAvailableFactor({ kind: 'did' }),
  UnsupportedVaultSuite: () => new errors.UnsupportedVaultSuite({ suite: 99 }),
}

function exportedErrorClasses(): Array<string> {
  return Object.entries(errors)
    .filter(([, value]) => typeof value === 'function' && value.prototype instanceof Error)
    .map(([name]) => name)
    .sort()
}

describe('vault error codes', () => {
  test('every exported error class is covered here', () => {
    expect(exportedErrorClasses()).toEqual(['VaultError', ...Object.keys(constructors)].sort())
  })

  test('every error carries a distinct reason', () => {
    const reasons = Object.values(constructors).map((build) => build().reason)
    expect(new Set(reasons).size).toBe(reasons.length)
  })

  test('a subclass does not inherit its parent reason', () => {
    const pin = new errors.VaultPinRejected({
      keyID: 'key',
      options: { attemptsRemaining: 2, retryAfter: 0 },
    })
    expect(pin).toBeInstanceOf(errors.VaultSecretRejected)
    expect(pin.reason).toBe('VAULT_PIN_REJECTED')
    expect(new errors.VaultSecretRejected({ kinds: ['passphrase'] }).reason).toBe(
      'VAULT_SECRET_REJECTED',
    )
  })

  test('the code survives serialisation that loses the class', () => {
    const caught: unknown = new errors.NoAvailableFactor({ kind: 'did' })
    const details =
      caught instanceof errors.VaultError ? { code: caught.code, data: caught.data } : null
    expect(JSON.parse(JSON.stringify(details))).toEqual({
      code: 'KK08',
      data: { reason: 'VAULT_FACTOR_UNAVAILABLE', kind: 'did' },
    })
  })
})
