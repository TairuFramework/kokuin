import { createIdentity, stringifyToken, verifyToken } from '@kokuin/token'
import { toB64U } from '@sozai/codec'
import { describe, expect, test } from 'vitest'

import { checkCapability, createCapability } from '../src/index.js'

describe('self-contained peer:4 capability grants', () => {
  test('repeated owner grants to the same audience verify without a cache', async () => {
    const [owner, audience] = await Promise.all([
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
    ])
    const permission = { act: 'read', res: 'documents/*' }
    const payload = { sub: owner.id, aud: audience.id, ...permission }
    const first = await createCapability({ signer: owner, payload })
    const second = await createCapability({ signer: owner, payload })

    for (const grant of [first, second]) {
      await expect(
        checkCapability({
          permission,
          payload: { iss: audience.id, sub: owner.id, cap: [stringifyToken(grant)] },
        }),
      ).resolves.toBeUndefined()
      expect(grant.payload.iss).toBe(owner.longForm)
    }
  })

  test('repeated delegated grants to the same audience verify without a cache', async () => {
    const [owner, delegate, audience] = await Promise.all([
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
    ])
    const permission = { act: 'read', res: 'documents/*' }
    const parent = await createCapability({
      signer: owner,
      payload: { sub: owner.id, aud: delegate.id, ...permission },
    })
    const parentCapability = stringifyToken(parent)
    const payload = { sub: owner.id, aud: audience.id, ...permission }
    const first = await createCapability({ signer: delegate, payload, parentCapability })
    const second = await createCapability({ signer: delegate, payload, parentCapability })

    for (const grant of [first, second]) {
      await expect(
        checkCapability({
          permission,
          payload: {
            iss: audience.id,
            sub: owner.id,
            cap: [stringifyToken(grant), parentCapability],
          },
        }),
      ).resolves.toBeUndefined()
      expect(grant.payload.iss).toBe(delegate.longForm)
    }
  })

  test('repeated member grants to the same audience verify their signatures without a cache', async () => {
    const [owner, member, audience] = await Promise.all([
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
      createIdentity({
        keys: [
          { purpose: 'write', alg: 'EdDSA' },
          { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
          {
            purpose: 'authority',
            alg: 'ML-DSA-65-Ed25519',
            privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
          },
        ],
        didMethod: 'peer:4',
      }),
    ])
    const options = {
      signer: member,
      payload: {
        sub: owner.id,
        aud: audience.id,
        act: 'read',
        res: 'documents/*',
        iat: 100,
        exp: 200,
      },
      member: { add: toB64U(new Uint8Array(32).fill(43)), g: 0 },
    }
    const first = await createCapability(options)
    const second = await createCapability(options)

    for (const grant of [first, second]) {
      const verified = await verifyToken({
        payloadType: 'leaf-cap',
        token: stringifyToken(grant),
        atTime: 150,
      })

      expect(verified.payload.iss).toBe(member.longForm)
      expect(verified.payload.mbr).toEqual(options.member)
    }
  })
})
