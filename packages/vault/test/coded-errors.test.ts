import { expect, test } from 'vitest'

import {
  InvalidVaultFactors,
  NoAvailableFactor,
  UnsupportedVaultSuite,
  VaultError,
  VaultPinRejected,
  VaultRecordPayloadError,
  VaultSecretRejected,
  VaultTampered,
} from '../src/index.js'

const cause = new Error('failure')
test.each([
  {
    error: new NoAvailableFactor({ kind: 'did' }),
    parent: VaultError,
    name: 'NoAvailableFactor',
    message: 'No available vault factor of kind "did" on this device',
    kind: 'did',
    code: 'KK08',
    data: { reason: 'VAULT_FACTOR_UNAVAILABLE', kind: 'did' },
  },
  {
    error: new InvalidVaultFactors({ reason: 'duplicate' }),
    parent: VaultError,
    name: 'InvalidVaultFactors',
    message: 'Invalid vault factor list: duplicate',
    code: 'KK02',
    data: { reason: 'VAULT_FACTORS_INVALID' },
  },
  {
    error: new UnsupportedVaultSuite({ suite: 99 }),
    parent: VaultError,
    name: 'UnsupportedVaultSuite',
    message: 'Unsupported vault suite 99',
    suite: 99,
    code: 'KK11',
    data: { reason: 'VAULT_SUITE_UNSUPPORTED', suite: 99 },
  },
  {
    error: new VaultTampered({ message: 'altered', options: { cause } }),
    parent: VaultError,
    name: 'VaultTampered',
    message: 'altered',
    cause,
    code: 'KK02',
    data: { reason: 'VAULT_TAMPERED' },
  },
  {
    error: new VaultSecretRejected({ kinds: ['passphrase'], options: { cause } }),
    parent: VaultError,
    name: 'VaultSecretRejected',
    message:
      "Vault passphrase rejected. If the secret is known to be correct, the wrapping's factor descriptors or ciphertext may have been altered -- the two are indistinguishable at this point.",
    kinds: ['passphrase'],
    cause,
    code: 'KK03',
    data: { reason: 'VAULT_SECRET_REJECTED', kinds: ['passphrase'] },
  },
  {
    error: new VaultPinRejected({
      keyID: 'key',
      options: { attemptsRemaining: 2, retryAfter: 5, cause },
    }),
    parent: VaultSecretRejected,
    name: 'VaultPinRejected',
    message:
      "Vault pin rejected for key key. If the secret is known to be correct, the wrapping's factor descriptors or ciphertext may have been altered -- the two are indistinguishable at this point.",
    kinds: ['pin'],
    attemptsRemaining: 2,
    retryAfter: 5,
    cause,
    code: 'KK03',
    data: { reason: 'VAULT_PIN_REJECTED', kinds: ['pin'], attemptsRemaining: 2, retryAfter: 5 },
  },
  {
    error: new VaultRecordPayloadError({
      type: 'vault.entry',
      id: 'entry',
      reason: 'invalid',
      cause,
    }),
    parent: Error,
    name: 'VaultRecordPayloadError',
    message: 'Vault record vault.entry entry: invalid',
    type: 'vault.entry',
    id: 'entry',
    cause,
    code: 'KK02',
    data: { reason: 'VAULT_RECORD_PAYLOAD_INVALID' },
  },
])('$name', ({ error, parent, ...expected }) => {
  expect(error).toBeInstanceOf(parent)
  expect(error).toMatchObject(expected)
  expect(error.data).toEqual(expected.data)
})
