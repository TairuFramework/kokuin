import type { DIDMethodResolver } from '@kokuin/token'
import { createIdentity, getAgreementKey } from '@kokuin/token'
import { createRuntime } from '@sozai/runtime'
import { describe, expect, test } from 'vitest'

import { getSuite } from '../src/index.js'

const runtime = createRuntime()
const suite = getSuite(1)
const recipientDID = 'did:kokuin:test-recipient'
const address = { keyID: 'key', keyVersion: 1, wrappingID: 'wrap' }

describe('async recipient agreement', () => {
  test('a resolver-backed recipient wraps and opens without a recipient resolver', async () => {
    const identity = await createIdentity({
      didMethod: 'peer:4',
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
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
