import { createTokenEncrypter, decryptToken, encryptToken } from '@kokuin/jwe'
import type { CryptoOptions } from '@kokuin/token'
import { CODECS, createIdentity, getDID, verifyToken } from '@kokuin/token'
import { x25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test, vi } from 'vitest'

import { createBrowserIdentity, createLegacyES256Identity } from '../src/identity.js'
import { generateKeyRecord } from '../src/utils.js'

describe('createBrowserIdentity', () => {
  test('yields a did:key EdDSA FullIdentity', async () => {
    const record = await generateKeyRecord()
    const identity = await createBrowserIdentity(record)
    expect(identity.id).toBe(getDID({ codec: CODECS.EdDSA, publicKey: record.publicKey }))
    expect(identity.publicKey).toEqual(record.publicKey)
  })

  test('signs tokens the @kokuin/token verifier accepts', async () => {
    const identity = await createBrowserIdentity(await generateKeyRecord())
    const token = await identity.signToken({ payload: { aud: 'did:key:zSomeone', sub: 'test' } })
    expect(token.header.alg).toBe('EdDSA')
    const verified = await verifyToken({ token })
    expect(verified.payload.iss).toBe(identity.id)
  })

  test('imports the agreement key into WebCrypto', async () => {
    const record = await generateKeyRecord()
    const identity = await createBrowserIdentity(record)
    const ephemeralSecret = new Uint8Array(32).fill(17)
    expect(
      await identity.agreeKey({ ephemeralPublicKey: x25519.getPublicKey(ephemeralSecret) }),
    ).toEqual(x25519.getSharedSecret(ephemeralSecret, x25519.getPublicKey(record.agreementSecret)))
    expect(() => createTokenEncrypter({ recipient: identity.id })).toThrow(
      /requires a long-form did:peer:4 X-Wing recipient/,
    )
  })

  test('decrypts a JWE addressed to a peer KEM identity', async () => {
    const identity = await createIdentity({
      didMethod: 'peer:4',
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(23) },
      ],
    })

    const jwe = await encryptToken({
      encrypter: createTokenEncrypter({ recipient: identity.longForm }),
      plaintext: new TextEncoder().encode('secret'),
    })
    expect(new TextDecoder().decode(await decryptToken({ decrypter: identity, jwe }))).toBe(
      'secret',
    )
  })

  test('rejects a payload whose iss is not this identity', async () => {
    const identity = await createBrowserIdentity(await generateKeyRecord())
    await expect(identity.signToken({ payload: { iss: 'did:key:zOther' } })).rejects.toThrow(
      /issuer does not match/,
    )
  })
})

describe('createLegacyES256Identity', () => {
  async function legacyRecord(): Promise<CryptoKeyPair> {
    return (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
    ])) as CryptoKeyPair
  }

  test('yields a did:key ES256 SigningIdentity — no decrypt', async () => {
    const identity = await createLegacyES256Identity(await legacyRecord())
    expect(identity.id).toMatch(/^did:key:z/)
    expect('decrypt' in identity).toBe(false)
    expect('agreeKey' in identity).toBe(false)
  })

  test('still signs verifiable tokens, with low-S normalization', async () => {
    const identity = await createLegacyES256Identity(await legacyRecord())
    for (let i = 0; i < 8; i++) {
      const token = await identity.signToken({ payload: { sub: `test-${i}` } })
      expect(token.header.alg).toBe('ES256')
      await expect(verifyToken({ token })).resolves.toBeDefined()
    }
  })
})

const providerSigning = vi.hoisted(() => ({ sign: vi.fn(), signBatch: vi.fn() }))
vi.mock('@kokuin/crypto', async (importOriginal) => {
  const actual = await importOriginal<{ nobleCrypto: NonNullable<CryptoOptions['crypto']> }>()
  return { ...actual, nobleCrypto: { ...actual.nobleCrypto, ...providerSigning } }
})

test('WebCrypto signs both algorithms without provider signing', async () => {
  const subtleSign = vi.spyOn(crypto.subtle, 'sign')
  try {
    const identity = await createBrowserIdentity(await generateKeyRecord())
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
    ])) as CryptoKeyPair
    const legacy = await createLegacyES256Identity(pair)
    for (const signer of [identity, legacy])
      await verifyToken({ token: await signer.signToken({ payload: { sub: 'retained' } }) })
    expect(subtleSign).toHaveBeenCalledTimes(2)
    expect(providerSigning.sign).not.toHaveBeenCalled()
    expect(providerSigning.signBatch).not.toHaveBeenCalled()
  } finally {
    subtleSign.mockRestore()
  }
})
