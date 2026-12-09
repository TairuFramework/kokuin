import type { KeyAgreementIdentityAgreeKeyParams } from '@kokuin/token'
import {
  CODECS,
  createIdentity,
  createPeer4DocumentMethod,
  type DIDMethodResolver,
  getDID,
  isPeer4,
  type KeyAgreementIdentity,
  type ResolvedAgreementKey,
  randomIdentity,
} from '@kokuin/token'
import { x25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import {
  createTokenEncrypterAsync,
  decryptToken,
  deriveSharedSecretAsync,
  encryptToken,
} from '../src/index.js'

const kokuinDID = 'did:kokuin:zTestProfile'

function buildProfile(): {
  resolver: DIDMethodResolver
  profileAgreement: KeyAgreementIdentity
} {
  const agreementPrivateKey = x25519.utils.randomSecretKey()
  const agreementPublicKey = x25519.getPublicKey(agreementPrivateKey)

  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async () => {
      throw new Error('unused in this test')
    },
    async resolveAgreementKey(did: string): Promise<Array<ResolvedAgreementKey>> {
      if (did !== kokuinDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      return [{ alg: 'X25519', publicKey: agreementPublicKey }]
    },
  }

  const profileAgreement: KeyAgreementIdentity = {
    id: kokuinDID,
    async agreeKey({
      ephemeralPublicKey,
    }: KeyAgreementIdentityAgreeKeyParams): Promise<Uint8Array> {
      return x25519.getSharedSecret(agreementPrivateKey, ephemeralPublicKey)
    },
  }

  return { resolver, profileAgreement }
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

describe('createTokenEncrypterAsync()', () => {
  test('encrypts to a resolver-backed DID and round-trips', async () => {
    const { resolver, profileAgreement } = buildProfile()
    const encrypter = await createTokenEncrypterAsync({
      recipient: kokuinDID,
      methods: [resolver],
    })
    expect(encrypter.recipientID).toBe(kokuinDID)

    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hello') })
    expect(decoder.decode(await decryptToken({ decrypter: profileAgreement, jwe }))).toBe('hello')
  })

  test('falls through to the sync path for a self-contained DID', async () => {
    const identity = randomIdentity()
    const encrypter = await createTokenEncrypterAsync({
      recipient: identity.id,
      methods: [],
    })
    expect(encrypter.recipientID).toBe(identity.id)

    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hi') })
    expect(decoder.decode(await decryptToken({ decrypter: identity, jwe }))).toBe('hi')
  })

  test('names the method when no resolver is registered', async () => {
    await expect(createTokenEncrypterAsync({ recipient: kokuinDID, methods: [] })).rejects.toThrow(
      /no resolver registered for did:kokuin/i,
    )
  })

  test('reports a method that cannot do key agreement', async () => {
    const signOnly: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => {
        throw new Error('unused')
      },
    }
    await expect(
      createTokenEncrypterAsync({ recipient: kokuinDID, methods: [signOnly] }),
    ).rejects.toThrow(/does not support key agreement/i)
  })

  test('reports a set holding no algorithm this package supports', async () => {
    const exotic: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => {
        throw new Error('unused')
      },
      resolveAgreementKey: async () => {
        return [{ alg: 'ML-KEM-768' as never, publicKey: new Uint8Array(1184) }]
      },
    }
    await expect(
      createTokenEncrypterAsync({ recipient: kokuinDID, methods: [exotic] }),
    ).rejects.toThrow(/no supported key agreement algorithm/i)
  })

  test('does not swallow the sync path own diagnostics for a did:peer:4 short form', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    expect(isPeer4(identity.id)).toBe(true)

    await expect(
      createTokenEncrypterAsync({ recipient: identity.id, methods: [] }),
    ).rejects.toThrow(/short form/)
  })

  test('does not swallow the sync path own diagnostics for an unsupported did:key algorithm', async () => {
    const did = getDID({ codec: CODECS.ES256, publicKey: new Uint8Array(33).fill(1) })
    await expect(createTokenEncrypterAsync({ recipient: did, methods: [] })).rejects.toThrow(
      /Unsupported DID algorithm for encryption/,
    )
  })
})

describe('deriveSharedSecretAsync()', () => {
  test('agrees with the resolver-backed recipient', async () => {
    const { resolver, profileAgreement } = buildProfile()
    const { sharedSecret, ephemeralPublicKey } = await deriveSharedSecretAsync({
      recipient: kokuinDID,
      methods: [resolver],
    })
    expect(await profileAgreement.agreeKey({ ephemeralPublicKey })).toEqual(sharedSecret)
  })

  test('falls through to the sync path for a self-contained DID', async () => {
    const identity = randomIdentity()
    const { sharedSecret, ephemeralPublicKey } = await deriveSharedSecretAsync({
      recipient: identity.id,
      methods: [],
    })
    expect(await identity.agreeKey({ ephemeralPublicKey })).toEqual(sharedSecret)
  })

  test('names the method when no resolver is registered', async () => {
    await expect(deriveSharedSecretAsync({ recipient: kokuinDID, methods: [] })).rejects.toThrow(
      /no resolver registered for did:kokuin/i,
    )
  })

  test('throws when handed something other than a DID string', async () => {
    const notAString = new Uint8Array(32) as unknown as string
    await expect(deriveSharedSecretAsync({ recipient: notAString, methods: [] })).rejects.toThrow(
      /DID string/,
    )
  })
})

describe.each([
  { name: 'createTokenEncrypterAsync', resolve: createTokenEncrypterAsync },
  { name: 'deriveSharedSecretAsync', resolve: deriveSharedSecretAsync },
])('$name recipient ordering', ({ resolve }) => {
  test('resolves long-form peer4 inline before a signing-only peer method', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    const peerMethod = createPeer4DocumentMethod({ load: async () => identity.longForm })
    const result = await resolve({ recipient: identity.longForm, methods: [peerMethod] })
    if ('encrypt' in result) {
      expect(result.recipientID).toBe(identity.id)
      const jwe = await result.encrypt(encoder.encode('inline recipient'))
      expect(decoder.decode(await decryptToken({ decrypter: identity, jwe }))).toBe(
        'inline recipient',
      )
    } else {
      expect(await identity.agreeKey({ ephemeralPublicKey: result.ephemeralPublicKey })).toEqual(
        result.sharedSecret,
      )
    }
  })

  test('refuses short-form peer4 consistently with and without a registered document method', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    const peerMethod = createPeer4DocumentMethod({ load: async () => identity.longForm })
    const error = `Cannot encrypt to a did:peer:4 short form: ${identity.id}. Pass the long form, which carries the document.`
    await expect(resolve({ recipient: identity.id, methods: [] })).rejects.toThrow(error)
    await expect(resolve({ recipient: identity.id, methods: [peerMethod] })).rejects.toThrow(error)
  })

  test('reports a long-form peer4 without X25519 before consulting the registry', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    const peerMethod = createPeer4DocumentMethod({ load: async () => identity.longForm })
    await expect(resolve({ recipient: identity.longForm, methods: [peerMethod] })).rejects.toThrow(
      `Recipient publishes no X25519 keyAgreement key: ${identity.id}`,
    )
  })

  test('keeps registry precedence for did:key', async () => {
    const identity = randomIdentity()
    const method: DIDMethodResolver = {
      method: 'key',
      resolve: async () => {
        throw new Error('unused')
      },
    }
    await expect(resolve({ recipient: identity.id, methods: [method] })).rejects.toThrow(
      'Cannot encrypt: key does not support key agreement',
    )
  })
})
