import { nobleCrypto } from '@kokuin/crypto'
import { createSigningIdentity, encodePublicKey } from '@kokuin/token'
import { expect, test } from 'vitest'

import { assertAgreementIndexes, authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  ControllerErrors,
  createAdd,
  createControllerIdentity,
  createInception,
  createRotate,
  didFromInception,
  withControllerIdentity,
} from '../src/index.js'
import { chainHead } from './chain-head.js'
import { memberDID } from './member-fixture.js'

const root = { profile: 0, seed: new Uint8Array(32).fill(7) }
const other = { profile: 0, seed: new Uint8Array(32).fill(8) }
const inception = await createInception(root)
const did = didFromInception(inception.event)
const log = { chain: [inception], events: [] }
const head = await chainHead(did, log.chain)
const key = encodePublicKey(createSigningIdentity({ privateKey: new Uint8Array(32).fill(5) }))
const add = {
  ...root,
  did,
  head,
  parents: [head.epoch],
  member: { key, did: memberDID(key), lease: 1_800_000_000 },
}
const rotate = { did, prior: inception.event, snapshot: { members: [], deny: [] } }

test.each([
  [
    'INVALID_DERIVATION_INDEX',
    'a negative index',
    async () => authorityPath({ profile: -1, gen: 0, seq: 0 }),
  ],
  [
    'INVALID_DERIVATION_INDEX',
    'an agreement index out of range',
    async () => assertAgreementIndexes({ profile: 0, gen: 0, seq: 0x80000000 }),
  ],
  [
    'INVALID_DERIVATION_INDEX',
    'a path index out of range',
    async () => deriveKeyPair({ seed: root.seed, path: "m/2147483648'", alg: 'EdDSA' }),
  ],
  [
    'INVALID_DERIVATION_PATH',
    'a path without a root',
    async () => deriveKeyPair({ seed: root.seed, path: "44'/876'", alg: 'EdDSA' }),
  ],
  [
    'INVALID_DERIVATION_PATH',
    'a path part that is not a number',
    async () => deriveKeyPair({ seed: root.seed, path: 'm/a', alg: 'EdDSA' }),
  ],
  [
    'UNSUPPORTED_DERIVATION_ALGORITHM',
    'an algorithm without key pairs',
    async () => deriveKeyPair({ seed: root.seed, path: "m/0'", alg: 'ML-DSA-65' }),
  ],
  [
    'CONTROLLER_KEY_MISMATCH',
    'an identity from another seed',
    () => createControllerIdentity({ ...other, log }),
  ],
  [
    'CONTROLLER_KEY_MISMATCH',
    'a member added with another seed',
    () => createAdd({ ...add, ...other }),
  ],
  [
    'CONTROLLER_KEY_MISMATCH',
    'a rotation with another seed',
    () => createRotate({ ...rotate, ...other }),
  ],
  ['INVALID_EPOCH_EVENT', 'an event without parents', () => createAdd({ ...add, parents: [] })],
  [
    'INVALID_EPOCH_EVENT',
    'a lease that is not an integer',
    () => createAdd({ ...add, member: { ...add.member, lease: 1.5 } }),
  ],
  [
    'SIGNING_PROVIDER_FAILED',
    'a provider that returns no signature',
    () => createInception({ ...root, crypto: { ...nobleCrypto, signBatch: async () => [] } }),
  ],
  [
    'CONTROLLER_IDENTITY_ENDED',
    'an identity used after its operation',
    async () => {
      const identity = await withControllerIdentity({ ...root, log, use: async (active) => active })
      return await identity.signToken({ payload: {} })
    },
  ],
] as const)('reports %s for %s', async (reason, _case, run) => {
  const error = await run().then(
    () => undefined,
    (cause: unknown) => cause,
  )
  expect(ControllerErrors.match(error, reason)?.data.reason).toBe(reason)
})
