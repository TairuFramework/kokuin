import {
  createIdentity,
  type DIDDoc,
  type DIDMethodResolver,
  encodeMultibase,
  encodePeer4,
  getAgreementKey,
  isPeer4,
} from '@kokuin/token'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { createTokenEncrypter, decryptToken, encapsulateTo, encryptToken } from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

describe('did:peer:4 keyAgreement', () => {
  async function createPeer4Identity() {
    return await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
      ],
    })
  }

  test('a sig+kem identity is peer:4 and publishes a keyAgreement key', async () => {
    const identity = await createPeer4Identity()
    expect(isPeer4(identity.id)).toBe(true)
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

  test('the published key is used, NOT the montgomery-derived signing key', async () => {
    const identity = await createPeer4Identity()
    const sig = identity.keys.find((key) => key.purpose === 'sig')
    const kem = identity.keys.find((key) => key.purpose === 'kem')
    if (sig == null || kem == null) throw new Error('expected a sig and a kem key')

    const derived = ed25519.utils.toMontgomery(sig.publicKey)
    expect(derived).not.toEqual(kem.publicKey)

    const good = await encryptToken({
      encrypter: createTokenEncrypter({ recipient: identity.longForm }),
      plaintext: encoder.encode('ok'),
    })
    expect(
      decoder.decode(
        await decryptToken({
          decrypter: identity,
          jwe: good,
        }),
      ),
    ).toBe('ok')

    const bad = await encryptToken({
      encrypter: createTokenEncrypter({ recipient: derived, algorithm: 'X25519' }),
      plaintext: encoder.encode('ok'),
    })
    await expect(
      decryptToken({
        decrypter: identity,
        jwe: bad,
      }),
    ).rejects.toThrow()
  })

  test('a short form throws — it carries no document to read the key from', async () => {
    const identity = await createPeer4Identity()
    expect(() => createTokenEncrypter({ recipient: identity.id })).toThrow(/short form/)
  })

  test('a peer:4 identity with no keyAgreement key throws a specific error', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    expect(isPeer4(identity.id)).toBe(true)
    expect(() => createTokenEncrypter({ recipient: identity.longForm })).toThrow(
      /no X-Wing keyAgreement key/,
    )
  })
})

describe('getAgreementKey() bounds and skips bad entries', () => {
  function x25519Multibase() {
    const codec = new Uint8Array([0xec, 0x01])
    const priv = x25519.utils.randomSecretKey()
    const pub = x25519.getPublicKey(priv)
    const tagged = new Uint8Array(codec.length + pub.length)
    tagged.set(codec, 0)
    tagged.set(pub, codec.length)
    return encodeMultibase(tagged)
  }

  test('an oversized publicKeyMultibase is rejected fast, not decoded', () => {
    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [
        { id: '#key-0', type: 'Multikey', publicKeyMultibase: `z${'1'.repeat(100_000)}` },
      ],
      keyAgreement: ['#key-0'],
    }

    const start = performance.now()
    const result = getAgreementKey(doc)
    const elapsed = performance.now() - start

    expect(result).toBeNull()
    expect(elapsed).toBeLessThan(20)
  })

  test('an undecodable keyAgreement entry before a good one still resolves the good one', () => {
    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [
        { id: '#key-bad', type: 'Multikey', publicKeyMultibase: 'mAAAA' },
        { id: '#key-good', type: 'Multikey', publicKeyMultibase: x25519Multibase() },
      ],
      keyAgreement: ['#key-bad', '#key-good'],
    }

    expect(getAgreementKey(doc)).not.toBeNull()
  })

  test('a wrong-length X25519 key is skipped, not returned or thrown', () => {
    const codec = new Uint8Array([0xec, 0x01])
    const shortKey = new Uint8Array(16)
    const tagged = new Uint8Array(codec.length + shortKey.length)
    tagged.set(codec, 0)
    tagged.set(shortKey, codec.length)

    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [
        { id: '#key-0', type: 'Multikey', publicKeyMultibase: encodeMultibase(tagged) },
      ],
      keyAgreement: ['#key-0'],
    }

    expect(getAgreementKey(doc)).toBeNull()
  })

  test('createTokenEncrypter surfaces the wrong-length case as "no keyAgreement key", not a noble RangeError', () => {
    const codec = new Uint8Array([0xec, 0x01])
    const shortKey = new Uint8Array(16)
    const tagged = new Uint8Array(codec.length + shortKey.length)
    tagged.set(codec, 0)
    tagged.set(shortKey, codec.length)

    const { longForm } = encodePeer4({
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [
        { id: '#key-0', type: 'Multikey', publicKeyMultibase: encodeMultibase(tagged) },
      ],
      keyAgreement: ['#key-0'],
    })

    expect(() => createTokenEncrypter({ recipient: longForm })).toThrow(
      /no X-Wing keyAgreement key/,
    )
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
