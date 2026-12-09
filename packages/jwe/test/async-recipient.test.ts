import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import {
  createIdentity,
  type DIDMethodResolver,
  getAgreementKey,
  randomIdentity,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  createTokenEncrypterAsync,
  decryptToken,
  deriveSharedSecretAsync,
  encapsulateTo,
} from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

const recipient = 'did:kokuin:zTestProfile'

async function buildProfile() {
  const identity = await createKEMRecipient()
  const key = getAgreementKey(identity.doc)
  if (key == null) throw new Error('missing key')
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async () => {
      throw new Error('unused')
    },
    resolveAgreementKey: async () => [{ ...key, alg: 'X-Wing' }],
  }
  return { identity, resolver }
}

describe('HPKE async recipients', () => {
  test('encrypts to a resolver-backed DID and round-trips', async () => {
    const { identity, resolver } = await buildProfile()
    const encrypter = await createTokenEncrypterAsync({ recipient, methods: [resolver] })
    expect(encrypter.recipientID).toBe(recipient)
    const plaintext = new TextEncoder().encode('hello')
    expect(
      await decryptToken({ decrypter: identity, jwe: await encrypter.encrypt(plaintext) }),
    ).toEqual(plaintext)
  })

  test('resolves a long-form peer4 inline before a signing-only resolver', async () => {
    const { identity } = await buildProfile()
    const resolver: DIDMethodResolver = {
      method: 'peer',
      resolve: async () => {
        throw new Error('unused')
      },
    }
    const encrypter = await createTokenEncrypterAsync({
      recipient: identity.longForm,
      methods: [resolver],
    })
    expect(encrypter.recipientID).toBe(identity.id)
    expect(
      await decryptToken({ decrypter: identity, jwe: await encrypter.encrypt(new Uint8Array()) }),
    ).toEqual(new Uint8Array())
  })

  test('rejects short forms even with a resolver', async () => {
    const { identity, resolver } = await buildProfile()
    await expect(
      createTokenEncrypterAsync({ recipient: identity.id, methods: [resolver] }),
    ).rejects.toThrow(identity.id)
  })

  test('rejects did:key even with a resolver', async () => {
    const did = randomIdentity().id
    const resolver: DIDMethodResolver = {
      method: 'key',
      resolve: async () => {
        throw new Error('unused')
      },
    }
    await expect(
      createTokenEncrypterAsync({ recipient: did, methods: [resolver] }),
    ).rejects.toThrow(did)
  })

  test('names the recipient when no resolver is registered', async () => {
    await expect(createTokenEncrypterAsync({ recipient, methods: [] })).rejects.toThrow(recipient)
  })

  test('reports a resolver that cannot do key agreement', async () => {
    const resolver: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => {
        throw new Error('unused')
      },
    }
    await expect(encapsulateTo({ recipient, methods: resolver })).rejects.toThrow(recipient)
  })

  test('rejects classical resolver keys', async () => {
    const resolver: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => {
        throw new Error('unused')
      },
      resolveAgreementKey: async () => [
        { alg: 'X25519', publicKey: new Uint8Array(32), encoded: 'unused' },
      ],
    }
    await expect(encapsulateTo({ recipient, methods: resolver })).rejects.toThrow(recipient)
  })

  test('routes encapsulation through the provider with fresh 64-byte randomness', async () => {
    const { identity } = await buildProfile()
    const randomness: Array<Uint8Array> = []
    const crypto: CryptoProvider = {
      ...nobleCrypto,
      async xwingEncapsulate(params) {
        randomness.push(params.randomness)
        if (nobleCrypto.xwingEncapsulate == null) throw new Error('missing provider')
        return nobleCrypto.xwingEncapsulate(params)
      },
    }
    for (let i = 0; i < 2; i++) {
      const result = await encapsulateTo({ recipient: identity.longForm, crypto })
      expect(await identity.decapsulate({ key: result.key, enc: result.enc })).toEqual(
        result.sharedSecret,
      )
    }
    expect(randomness).toHaveLength(2)
    expect(randomness[0]).toHaveLength(64)
    expect(randomness[1]).toHaveLength(64)
    expect(randomness[0]).not.toEqual(randomness[1])
    await expect(
      encapsulateTo({
        recipient: identity.longForm,
        crypto: { ...crypto, xwingEncapsulate: undefined },
      }),
    ).rejects.toThrow(/X-Wing/)
  })
})

test('deriveSharedSecretAsync retains the classical helper', async () => {
  const identity = randomIdentity()
  const { sharedSecret, ephemeralPublicKey } = await deriveSharedSecretAsync({
    recipient: identity.id,
    methods: [],
  })
  expect(await identity.agreeKey({ ephemeralPublicKey })).toEqual(sharedSecret)
})

test('rejects X25519 peer4 recipients', async () => {
  const identity = await createIdentity({
    keys: [
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X25519' },
    ],
  })
  await expect(createTokenEncrypterAsync({ recipient: identity.longForm })).rejects.toThrow(
    identity.longForm,
  )
})
