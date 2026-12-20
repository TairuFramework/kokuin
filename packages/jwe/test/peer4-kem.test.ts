import {
  createIdentity,
  type DIDMethodResolver,
  encodeMultibase,
  encodePeer4,
  getAgreementKey,
  isDeviceDID,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { createTokenEncrypter, decryptToken, encapsulateTo, encryptToken } from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

describe('did:peer:4 keyAgreement', () => {
  async function createPeer4Identity() {
    return await createIdentity({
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
  }

  test('a sig+kem identity is peer:4 and publishes a keyAgreement key', async () => {
    const identity = await createPeer4Identity()
    expect(isDeviceDID(identity.id)).toBe(true)
    expect(identity.doc.keyAgreement).toEqual(['#key-1'])
  })

  test('encrypting to the long form uses the published keyAgreement key', async () => {
    const identity = await createPeer4Identity()
    const encrypter = createTokenEncrypter({ recipient: identity.longForm })
    expect(encrypter.recipientID).toBe(identity.id)

    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hello') })
    expect(
      decoder.decode(
        await decryptToken({
          decrypter: identity,
          jwe,
        }),
      ),
    ).toBe('hello')
  })

  test('a short form throws — it carries no document to read the key from', async () => {
    const identity = await createPeer4Identity()
    expect(() => createTokenEncrypter({ recipient: identity.id })).toThrow(/short form/)
  })

  test('a peer document with no agreement relationship is refused', async () => {
    const identity = await createPeer4Identity()
    const doc = { ...identity.doc }
    delete doc.keyAgreement
    const { longForm } = encodePeer4(doc)
    expect(() => createTokenEncrypter({ recipient: longForm })).toThrow('keyAgreement')
  })
})

describe('getAgreementKey validates every method', () => {
  test.each([
    { name: 'empty', encoded: '' },
    { name: 'unsupported multibase', encoded: 'mAAAA' },
    { name: 'invalid base58', encoded: 'z0' },
    { name: 'oversized', encoded: `z${'1'.repeat(100_000)}` },
  ])('refuses $name agreement key', async ({ encoded }) => {
    const identity = await createKEMRecipient()
    const method = identity.doc.verificationMethod[1]
    if (method == null) throw new Error('Missing agreement method')
    method.publicKeyMultibase = encoded
    expect(() => getAgreementKey(identity.doc)).toThrow('key-length')
  })

  test('a wrong-length agreement key is refused by both lookup and encryption', async () => {
    const identity = await createKEMRecipient()
    const method = identity.doc.verificationMethod[1]
    if (method == null) throw new Error('Missing agreement method')
    method.publicKeyMultibase = encodeMultibase(
      new Uint8Array([0x81, 0x80, 0xc0, 0x01, ...new Uint8Array(16)]),
    )
    expect(() => getAgreementKey(identity.doc)).toThrow('key-length')
    const { longForm } = encodePeer4(identity.doc)
    expect(() => createTokenEncrypter({ recipient: longForm })).toThrow('key-length')
  })
})

test('encapsulateTo did:kokuin uses resolveAgreementKey', async () => {
  const identity = await createKEMRecipient()
  const key = getAgreementKey(identity.doc)
  if (key == null || key.alg !== 'X-Wing') throw new Error('missing X-Wing key')
  const calls: Array<string> = []
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async () => {
      throw new Error('unused')
    },
    resolveAgreementKey: async (did) => {
      calls.push(did)
      return [{ ...key, alg: 'X-Wing' }]
    },
  }
  const result = await encapsulateTo({ recipient: 'did:kokuin:test', methods: resolver })
  expect(calls).toEqual(['did:kokuin:test'])
  expect(result.key).toBe(key.encoded)
  expect(result.enc).toHaveLength(1120)
  expect(await identity.decapsulate({ enc: result.enc, key: result.key })).toEqual(
    result.sharedSecret,
  )
})
