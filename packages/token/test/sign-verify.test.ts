import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { equals } from 'uint8arrays'
import { describe, expect, test } from 'vitest'

import { createSigningIdentity, randomIdentity } from '../src/identity.js'
import { randomPrivateKey } from '../src/signer.js'
import { verifyToken } from '../src/token.js'
import { getVerifier } from '../src/verifier.js'

describe('createSigningIdentity()', () => {
  test('returns the same id for the same private key', () => {
    const privateKey = randomPrivateKey()
    const identity1 = createSigningIdentity({ privateKey })
    const identity2 = createSigningIdentity({ privateKey })
    expect(identity2.id).toBe(identity1.id)
  })
})

describe('randomIdentity()', () => {
  test('returns a random identity', () => {
    const identity1 = randomIdentity()
    const identity2 = randomIdentity()
    expect(identity2.id).not.toBe(identity1.id)
  })
})

describe('sign and verify', () => {
  test('EdDSA round-trip via identity', async () => {
    const identity = randomIdentity()
    const token = await identity.signToken({ payload: { test: true } })
    const verified = await verifyToken({ payloadType: 'mutation', token })
    expect(verified.payload.test).toBe(true)
    expect((verified.payload as Record<string, unknown>).iss).toBe(identity.id)
  })

  test('audience validation', async () => {
    const identity = randomIdentity()
    const token = await identity.signToken({ payload: { aud: 'did:key:service-a' } })

    await expect(
      verifyToken({ payloadType: 'mutation', token, audience: 'did:key:service-a' }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({
        payloadType: 'mutation',
        token,
        audience: ['did:key:other', 'did:key:service-a'],
      }),
    ).resolves.toBeDefined()
    await expect(verifyToken({ payloadType: 'mutation', token })).resolves.toBeDefined()
    await expect(
      verifyToken({ payloadType: 'mutation', token, audience: 'did:key:service-b' }),
    ).rejects.toThrow(/audience/)

    const noAud = await identity.signToken({ payload: { test: true } })
    await expect(
      verifyToken({ payloadType: 'mutation', token: noAud, audience: 'did:key:service-a' }),
    ).rejects.toThrow(/audience/)

    await expect(verifyToken({ payloadType: 'mutation', token, audience: [] })).rejects.toThrow(
      /audience/,
    )
  })

  test('audience validation rejects unsigned and alg:none tokens', async () => {
    const unsigned = { header: { typ: 'JWT', alg: 'none' }, payload: { aud: 'did:key:service-a' } }
    await expect(
      verifyToken({
        payloadType: 'mutation',
        token: unsigned as never,
        audience: 'did:key:service-a',
      }),
    ).rejects.toThrow(/requires a signed token/)

    const header = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'none' })).toString('base64url')
    const payload = Buffer.from(JSON.stringify({ aud: 'did:key:service-a' })).toString('base64url')
    await expect(
      verifyToken({
        payloadType: 'mutation',
        token: `${header}.${payload}.`,
        audience: 'did:key:service-a',
      }),
    ).rejects.toThrow(/requires a signed token/)

    await expect(
      verifyToken({ payloadType: 'mutation', token: unsigned as never }),
    ).rejects.toThrow(/unsigned tokens rejected/)

    await expect(
      verifyToken({ payloadType: 'mutation', token: unsigned as never, allowUnsigned: true }),
    ).resolves.toBeDefined()
  })

  test('EdDSA low-level signature', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const publicKey = ed25519.getPublicKey(privateKey)
    const message = new Uint8Array([1, 2, 3])
    const signature = ed25519.sign(message, privateKey)
    const verify = getVerifier({ payloadType: 'mutation', algorithm: 'EdDSA' })
    const verified = await verify({ signature, message, publicKey })
    expect(verified).toBe(true)
    const failed = await verify({
      signature,
      message,
      publicKey: new Uint8Array(32),
    })
    expect(failed).toBe(false)
  })

  test('ES256 low-level signature', async () => {
    const { publicKey, secretKey } = p256.keygen()
    const message = new Uint8Array([1, 2, 3])
    const signature = p256.sign(message, secretKey)
    const verify = getVerifier({ payloadType: 'mutation', algorithm: 'ES256' })
    const verified = await verify({ signature, message, publicKey })
    expect(verified).toBe(true)
    const failed = await verify({
      signature,
      message,
      publicKey: p256.keygen().publicKey,
    })
    expect(failed).toBe(false)
  })

  test('ES256 rejects malleable high-S signatures', async () => {
    const { publicKey, secretKey } = p256.keygen()
    const verify = getVerifier({ payloadType: 'mutation', algorithm: 'ES256' })
    for (let i = 0; i < 256; i++) {
      const message = new TextEncoder().encode(`malleability-${i}`)
      const lowS = p256.sign(message, secretKey, { lowS: true })
      const maybeHighS = p256.sign(message, secretKey, { lowS: false })
      if (!equals(lowS, maybeHighS)) {
        expect(await verify({ signature: lowS, message, publicKey })).toBe(true)
        expect(await verify({ signature: maybeHighS, message, publicKey })).toBe(false)
        return
      }
    }
    throw new Error('no high-S signature found in 256 attempts')
  })
})
