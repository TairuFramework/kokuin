import type { DIDMethodResolver } from '@kokuin/token'
import { createIdentity, getAgreementKey } from '@kokuin/token'
import { toB64 } from '@sozai/codec'
import { createRuntime } from '@sozai/runtime'
import { describe, expect, test } from 'vitest'

import { getSuite, VaultSecretRejected, VaultTampered } from '../src/index.js'

const runtime = createRuntime()
const suite = getSuite(1)
const recipientDID = 'did:kokuin:test-recipient'
const address = { keyID: 'key', keyVersion: 1, wrappingID: 'wrap' }

describe('async recipient agreement', () => {
  test('a resolver-backed recipient wraps and opens without a recipient resolver', async () => {
    const identity = await createIdentity({
      didMethod: 'peer:4',
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
    })
    const kem = identity.keys.find((key) => key.purpose === 'kem' && key.alg === 'X-Wing')
    if (kem == null) throw new Error('missing agreement key')
    const agreement = getAgreementKey(identity.doc)
    if (agreement == null) throw new Error('missing encoded agreement key')
    const resolver: DIDMethodResolver = {
      method: 'kokuin',
      resolve() {
        throw new Error('unexpected signature resolution')
      },
      async resolveAgreementKey(subject) {
        expect(subject).toBe(recipientDID)
        return [
          {
            alg: 'X-Wing',
            publicKey: kem.publicKey,
            encoded: agreement.encoded,
          },
        ]
      },
    }
    const contentKey = suite.generateContentKey(runtime)
    const wrapped = await suite.wrap({
      ...address,
      runtime,
      contentKey,
      factors: [{ kind: 'did', recipientDID }],
      methods: [resolver],
    })
    expect(
      await suite.unwrap({
        ...address,
        ...wrapped,
        identity,
      }),
    ).toEqual(contentKey)
  })

  test('an unresolvable recipient fails closed', async () => {
    await expect(
      suite.wrap({
        ...address,
        runtime,
        contentKey: suite.generateContentKey(runtime),
        factors: [{ kind: 'did', recipientDID }],
        methods: [],
      }),
    ).rejects.toThrow(/no resolver supporting key agreement/i)
  })
})

test.each(['direct', 'copy', 'wrapped'])('classifies a %s missing DID key error', async (mode) => {
  const identity = await createIdentity({
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing' },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  const other = await createIdentity({
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing' },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  const wrapped = await suite.wrap({
    ...address,
    runtime,
    contentKey: suite.generateContentKey(runtime),
    factors: [{ kind: 'did', recipientDID: other.longForm }],
  })
  const opened = suite.unwrap({
    ...address,
    ...wrapped,
    identity: {
      id: identity.id,
      async decapsulate(params) {
        try {
          return await identity.decapsulate(params)
        } catch (cause) {
          if (mode === 'direct') throw cause
          if (mode === 'copy' && cause instanceof Error && 'code' in cause && 'data' in cause) {
            throw Object.assign(new Error(cause.message), { code: cause.code, data: cause.data })
          }
          throw new Error('Decapsulation failed', { cause })
        }
      },
    },
  })
  if (mode === 'wrapped') {
    await expect(opened).rejects.toBeInstanceOf(VaultTampered)
    return
  }
  await expect(opened).rejects.toBeInstanceOf(VaultSecretRejected)
  await expect(opened).rejects.toMatchObject({ kinds: ['did'] })
})

test.each(['decode', 'short', 'long', 'decapsulation'])(
  'a DID %s failure is tampering',
  async (failure) => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
    })
    const wrapped = await suite.wrap({
      ...address,
      runtime,
      contentKey: suite.generateContentKey(runtime),
      factors: [{ kind: 'did', recipientDID: identity.longForm }],
    })
    const descriptors = wrapped.descriptors.map((descriptor) => ({
      ...descriptor,
      params: { ...descriptor.params },
    }))
    const descriptor = descriptors[0]
    if (descriptor === undefined) throw new Error('Missing DID descriptor')
    if (failure !== 'decapsulation')
      descriptor.params.enc =
        failure === 'decode' ? '!' : toB64(new Uint8Array(failure === 'short' ? 1119 : 1121))
    const recipient =
      failure === 'decapsulation'
        ? {
            id: identity.id,
            async decapsulate() {
              throw new Error('provider rejected ciphertext')
            },
          }
        : identity
    await expect(
      suite.unwrap({ ...address, ...wrapped, descriptors, identity: recipient }),
    ).rejects.toBeInstanceOf(VaultTampered)
  },
)
