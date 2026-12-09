import { createIdentity, createInMemoryDIDCache, isPeer4, verifyToken } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, it } from 'vitest'

import { createTokenEncrypter, decryptToken, encryptToken } from '../src/index.js'

describe('createIdentity', () => {
  it('emits did:key for a single classical signing key', async () => {
    const identity = await createIdentity({ keys: [{ purpose: 'sig', alg: 'EdDSA' }] })
    expect(identity.id.startsWith('did:key:')).toBe(true)
    expect(identity.longForm).toBe(identity.id)
  })

  it('emits did:peer:4 for multi-key identities', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    expect(isPeer4(identity.id)).toBe(true)
    expect(identity.longForm).not.toBe(identity.id)
    expect(identity.doc.verificationMethod.length).toBe(2)
  })

  it('rejects didMethod: "key" with multi-key input', async () => {
    await expect(
      createIdentity({
        keys: [
          { purpose: 'sig', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X25519' },
        ],
        didMethod: 'key',
      }),
    ).rejects.toThrow(/InvalidMethod/)
  })

  it('signs and verifies a token using a peer:4 multi-key identity', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm: identity.id, doc: identity.doc })
    const signed = await identity.signToken({ payload: { aud: 'someone' } })
    expect(signed.header.kid).toBeDefined()
    expect(signed.payload.iss).toBe(identity.longForm)
    const verified = await verifyToken({
      token: signed,
      resolver: (did) => cache.get(did),
    })
    expect((verified as { verifiedPublicKey: Uint8Array }).verifiedPublicKey.length).toBe(32)
  })

  it('allows explicit kid selection', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    const signed = await identity.signToken({ payload: { aud: 'a' }, kid: '#key-1' })
    expect(signed.header.kid).toBe('#key-1')
  })

  it('accepts caller-provided private keys', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA', privateKey: priv }],
    })
    expect(identity.id.startsWith('did:key:')).toBe(true)
    const signed = await identity.signToken({ payload: {} })
    expect(signed.payload.iss).toBe(identity.id)
  })

  it('decrypts a token directly with a multi-key identity', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    const kemKey = identity.keys.find((k) => k.purpose === 'kem')
    if (kemKey == null) throw new Error('no kem key')
    const plaintext = new TextEncoder().encode('hello world')
    const encrypter = createTokenEncrypter({
      recipient: kemKey.publicKey,
      algorithm: 'X25519',
    })
    const jwe = await encryptToken({ encrypter, plaintext })
    const decrypted = await decryptToken({
      decrypter: identity,
      jwe,
    })
    expect(new TextDecoder().decode(decrypted)).toBe('hello world')
  })

  it('decrypts via the birational map when no explicit KEM key is present (did:key)', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
    })
    const plaintext = new TextEncoder().encode('hello world')
    const key = identity.keys[0]
    if (key == null) throw new Error('missing signing key')
    const encrypter = createTokenEncrypter({
      recipient: ed25519.utils.toMontgomery(key.publicKey),
      algorithm: 'X25519',
    })
    const jwe = await encryptToken({ encrypter, plaintext })
    const decrypted = await decryptToken({
      decrypter: identity,
      jwe,
    })
    expect(new TextDecoder().decode(decrypted)).toBe('hello world')
  })

  it('throws when agreeing without any agreement key (did:peer:4, no kem key)', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    expect(isPeer4(identity.id)).toBe(true)
    await expect(identity.agreeKey({ ephemeralPublicKey: new Uint8Array(32) })).rejects.toThrow(
      /no KEM key|no kem key/i,
    )
  })
})
