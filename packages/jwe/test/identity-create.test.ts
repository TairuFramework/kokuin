import { createIdentity, createInMemoryDIDCache, isDeviceDID, verifyToken } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, it } from 'vitest'

import { createTokenEncrypter, decryptToken, encryptToken } from '../src/index.js'

describe('createIdentity', () => {
  it('emits did:key for a single classical signing key', async () => {
    const identity = await createIdentity({ keys: [{ purpose: 'write', alg: 'EdDSA' }] })
    expect(identity.id.startsWith('did:key:')).toBe(true)
    expect(identity.longForm).toBe(identity.id)
  })

  it('emits did:peer:4 for multi-key identities', async () => {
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
    expect(isDeviceDID(identity.id)).toBe(true)
    expect(identity.longForm).not.toBe(identity.id)
    expect(identity.doc.verificationMethod.length).toBe(3)
  })

  it('rejects didMethod: "key" with multi-key input', async () => {
    await expect(
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing' },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'key',
      }),
    ).rejects.toThrow(/InvalidMethod/)
  })

  it('signs and verifies a token using a peer:4 multi-key identity', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        { purpose: 'authority', alg: 'ML-DSA-65-Ed25519' },
      ],
    })
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm: identity.id, doc: identity.doc })
    const signed = await identity.signToken({ payload: { aud: 'someone' } })
    expect(signed.header.kid).toBeDefined()
    expect(signed.payload.iss).toBe(identity.longForm)
    const verified = await verifyToken({
      keyPurpose: 'write',
      token: signed,
      resolver: (did) => cache.get(did),
    })
    expect((verified as { verifiedPublicKey: Uint8Array }).verifiedPublicKey.length).toBe(32)
  })

  it('refuses an authority fragment at the write entry point', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        { purpose: 'authority', alg: 'ML-DSA-65-Ed25519' },
      ],
    })
    await expect(identity.signToken({ payload: { aud: 'a' }, kid: '#key-2' })).rejects.toThrow(
      'Signing key does not match entry point',
    )
  })

  it('accepts caller-provided private keys', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const identity = await createIdentity({
      keys: [{ purpose: 'write', alg: 'EdDSA', privateKey: priv }],
    })
    expect(identity.id.startsWith('did:key:')).toBe(true)
    const signed = await identity.signToken({ payload: {} })
    expect(signed.payload.iss).toBe(identity.id)
  })

  it('decrypts a token directly with a multi-key identity', async () => {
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
    const kemKey = identity.keys.find((k) => k.purpose === 'kem')
    if (kemKey == null) throw new Error('no kem key')
    const plaintext = new TextEncoder().encode('hello world')
    const encrypter = createTokenEncrypter({
      recipient: identity.longForm,
    })
    const jwe = await encryptToken({ encrypter, plaintext })
    const decrypted = await decryptToken({
      decrypter: identity,
      jwe,
    })
    expect(new TextDecoder().decode(decrypted)).toBe('hello world')
  })

  it('did:key identities refuse decapsulation', async () => {
    const identity = await createIdentity({ keys: [{ purpose: 'write', alg: 'EdDSA' }] })
    await expect(
      identity.decapsulate({ enc: new Uint8Array(1120), key: 'unknown' }),
    ).rejects.toThrow(/Unknown KEM key/)
  })
})
