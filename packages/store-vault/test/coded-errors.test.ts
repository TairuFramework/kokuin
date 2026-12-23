import { VaultErrors } from '@kokuin/vault'
import { expect, test } from 'vitest'

import {
  VaultKeyLocked,
  VaultModeConflict,
  VaultNotAuthorized,
  VaultNotFound,
  VaultRepairPending,
  VaultSecretUnverifiable,
  VaultSupersededBranch,
  VaultWriteConflict,
} from '../src/index.js'
import { isVaultError } from '../src/vault-error.js'

test.each([
  {
    error: new VaultNotAuthorized({ verb: 'read' }),
    parent: Error,
    name: 'VaultNotAuthorized',
    message: 'Vault read authority refused the operation',
    code: 'KK04',
    data: { reason: 'VAULT_NOT_AUTHORIZED' },
  },
  {
    error: new VaultNotFound(),
    parent: Error,
    name: 'VaultNotFound',
    message: 'Vault key, entry or authenticated evidence not found',
    code: 'KK05',
    data: { reason: 'VAULT_NOT_FOUND' },
  },
  {
    error: new VaultKeyLocked(),
    parent: Error,
    name: 'VaultKeyLocked',
    message: 'Vault key requires supplied factors',
    code: 'KK03',
    data: { reason: 'VAULT_KEY_LOCKED' },
  },
  {
    error: new VaultRepairPending(),
    parent: Error,
    name: 'VaultRepairPending',
    message: 'Vault branch material is unavailable for repair',
    code: 'KK08',
    data: { reason: 'VAULT_REPAIR_PENDING' },
  },
  {
    error: new VaultSecretUnverifiable({
      wrappingID: 'wrap',
      recipientDID: 'did:key:test',
      factorKinds: ['pin'],
    }),
    parent: Error,
    name: 'VaultSecretUnverifiable',
    message: 'Retained foreign DID wrapping requires explicit trust and supplied secret inputs',
    wrappingID: 'wrap',
    recipientDID: 'did:key:test',
    factorKinds: ['pin'],
    code: 'KK06',
    data: {
      reason: 'VAULT_SECRET_UNVERIFIABLE',
      wrappingID: 'wrap',
      recipientDID: 'did:key:test',
      factorKinds: ['pin'],
    },
  },
  {
    error: new VaultSupersededBranch(),
    parent: Error,
    name: 'VaultSupersededBranch',
    message: 'Entry belongs to a superseded content-key branch',
    code: 'KK06',
    data: { reason: 'VAULT_SUPERSEDED_BRANCH' },
  },
  {
    error: new VaultModeConflict(),
    parent: Error,
    name: 'VaultModeConflict',
    message: 'The record belongs to another vault storage mode',
    code: 'KK06',
    data: { reason: 'VAULT_MODE_CONFLICT' },
  },
  {
    error: new VaultWriteConflict(),
    parent: Error,
    name: 'VaultWriteConflict',
    message: 'Vault write preconditions no longer hold',
    code: 'KK06',
    data: { reason: 'VAULT_WRITE_CONFLICT' },
  },
])('$name', ({ error, parent, ...expected }) => {
  expect(error).toBeInstanceOf(parent)
  expect(error).toMatchObject(expected)
  expect(error.data).toEqual(expected.data)
})

const reasons = [
  'VAULT_PIN_REJECTED',
  'VAULT_SECRET_REJECTED',
  'VAULT_TAMPERED',
  'VAULT_FACTOR_UNAVAILABLE',
  'VAULT_RECORD_PAYLOAD_INVALID',
] as const

test.each(reasons)('only recognises %s on the outer error', (reason) => {
  const error = VaultErrors.create(reason, { message: 'failure' })
  expect(isVaultError({ code: error.code, data: error.data }, reason)).toBe(true)
  expect(isVaultError(new Error('wrapped', { cause: error }), reason)).toBe(false)
  expect(isVaultError(new AggregateError([error]), reason)).toBe(false)
})
