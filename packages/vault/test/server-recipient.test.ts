import type { DIDMethodResolver, KEMIdentity } from '@kokuin/token'
import { createIdentity, getAgreementKey, isKEMIdentity } from '@kokuin/token'
import { createRuntime } from '@sozai/runtime'
import { expect, test } from 'vitest'

import { getSuite, NoAvailableFactor } from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

const runtime = createRuntime()
const suite = getSuite(1)
const address = { wrappingID: 'w-server-recipient', keyID: 'k-server-recipient', keyVersion: 1 }

test('wraps to a did:kokuin through resolveAgreementKey and unwraps with a KEMIdentity holding that key', async () => {
  const holder = await createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(23) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  const agreement = getAgreementKey(holder.doc)
  if (agreement == null || agreement.alg !== 'X-Wing') throw new Error('missing X-Wing key')
  const recipient = 'did:kokuin:server-recipient'
  const calls: Array<string> = []
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async () => {
      throw new Error('unexpected signing resolution')
    },
    resolveAgreementKey: async (did) => {
      calls.push(did)
      return [{ ...agreement, alg: 'X-Wing' }]
    },
  }
  const identity: KEMIdentity = { id: recipient, decapsulate: holder.decapsulate }
  expect(isKEMIdentity(identity)).toBe(true)
  const contentKey = suite.generateContentKey(runtime)
  const wrapped = await suite.wrap({
    ...address,
    runtime,
    contentKey,
    factors: [{ kind: 'did', recipientDID: recipient }],
    methods: [resolver],
  })
  expect(calls).toEqual([recipient])
  expect(wrapped.descriptors[0]?.params).toMatchObject({ recipient, key: agreement.encoded })
  expect(await suite.unwrap({ ...address, ...wrapped, identity })).toEqual(contentKey)
  await expect(suite.unwrap({ ...address, ...wrapped, identity: null })).rejects.toThrow(
    NoAvailableFactor,
  )
  const stranger = await createKEMRecipient()
  await expect(suite.unwrap({ ...address, ...wrapped, identity: stranger })).rejects.toThrow()
})
