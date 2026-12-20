import { nobleCrypto } from '@kokuin/crypto'
import { ed25519 } from '@noble/curves/ed25519.js'
import { fromUTF } from '@sozai/codec'
import { canonicalStringify } from '@sozai/json'
import { describe, expect, it, test, vi } from 'vitest'

import { getAgreementKey } from '../src/did.js'
import type { Identity, SigningIdentity } from '../src/identity.js'
import {
  createDeviceIdentity,
  createIdentity,
  createSigningIdentity,
  isKEMIdentity,
  isOwnIdentity,
  isSigningIdentity,
  KEMKeyNotHeldError,
  randomIdentity,
} from '../src/identity.js'
import { DEFAULT_MAX_DOC_SIZE } from '../src/peer4-limits.js'
import { verifyToken } from '../src/token.js'

describe('identity type guards', () => {
  test('isSigningIdentity returns true for signing identity', () => {
    const identity: SigningIdentity = {
      id: 'did:key:z123',
      alg: 'EdDSA',
      signToken: async () => ({}) as never,
    }
    expect(isSigningIdentity(identity)).toBe(true)
  })

  test.each(['device', 'explicit'] as const)(
    '%s three-key identity supports signing without being an own single-key identity',
    async (builder) => {
      const identity =
        builder === 'device'
          ? await createDeviceIdentity({
              writeSeed: new Uint8Array(32).fill(1),
              authoritySeed: new Uint8Array(32).fill(2),
              agreementSeed: new Uint8Array(32).fill(3),
            })
          : await createIdentity({
              keys: [
                { purpose: 'write', alg: 'EdDSA' },
                { purpose: 'authority', alg: 'ML-DSA-65-Ed25519' },
                { purpose: 'kem', alg: 'X-Wing' },
              ],
              didMethod: 'peer:4',
            })
      expect(isSigningIdentity(identity)).toBe(true)
      expect(isOwnIdentity(identity)).toBe(false)
    },
  )

  test('single-key did:key identity passes both guards', () => {
    const identity = randomIdentity()
    expect(identity.id).toMatch(/^did:key:/)
    expect(isSigningIdentity(identity)).toBe(true)
    expect(isOwnIdentity(identity)).toBe(true)
  })

  test('rejects an identity without signToken', () => {
    const identity = { id: 'did:key:z123' as const, alg: 'EdDSA', publicKey: new Uint8Array() }
    expect(isSigningIdentity(identity)).toBe(false)
  })

  test('own identity requires both single-key fields', () => {
    const identity = randomIdentity()
    const { publicKey, ...withoutPublicKey } = identity
    const { privateKey, ...withoutPrivateKey } = identity
    expect(publicKey).toBeInstanceOf(Uint8Array)
    expect(privateKey).toBeInstanceOf(Uint8Array)
    expect(isOwnIdentity(withoutPublicKey)).toBe(false)
    expect(isOwnIdentity(withoutPrivateKey)).toBe(false)
  })

  test('signing identity requires id, alg and a callable signToken', () => {
    const identity = randomIdentity()
    const { alg, ...withoutAlg } = identity
    expect(alg).toBe('EdDSA')
    expect(isSigningIdentity(withoutAlg)).toBe(false)
    const nonCallable = { ...identity, signToken: true }
    const invalidAlgorithm = { ...identity, alg: undefined }
    expect(isSigningIdentity(nonCallable)).toBe(false)
    expect(isSigningIdentity(invalidAlgorithm)).toBe(false)
  })

  test('isSigningIdentity returns false for plain identity', () => {
    const identity: Identity = { id: 'did:key:z123' }
    expect(isSigningIdentity(identity)).toBe(false)
  })
})

describe('createSigningIdentity', () => {
  test('creates a signing identity from Ed25519 private key', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const identity = createSigningIdentity({ privateKey })
    expect(identity.id).toMatch(/^did:key:z/)
    expect(isSigningIdentity(identity)).toBe(true)
    const token = await identity.signToken({ payload: { test: true } })
    expect(token.payload.iss).toBe(identity.id)
    const verified = await verifyToken({ payloadType: 'mutation', token })
    expect(verified).toBeDefined()
  })

  test('rejects payload with mismatched issuer using generic error', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const identity = createSigningIdentity({ privateKey })
    await expect(identity.signToken({ payload: { iss: 'did:key:wrong' } })).rejects.toThrow(
      'Invalid payload: issuer does not match signer',
    )
  })
})

describe('randomIdentity', () => {
  test('generates a random identity with private key', () => {
    const identity = randomIdentity()
    expect(identity.id).toMatch(/^did:key:z/)
    expect(identity.privateKey).toBeInstanceOf(Uint8Array)
    expect(isSigningIdentity(identity)).toBe(true)
    expect(isKEMIdentity(identity)).toBe(false)
  })

  test('generates unique identities', () => {
    const id1 = randomIdentity()
    const id2 = randomIdentity()
    expect(id2.id).not.toBe(id1.id)
  })
})

describe('MultiKeyIdentity.signToken first-per-aud long-form policy', () => {
  it('uses long form on first token to a new aud, short form thereafter', async () => {
    const identity = await createIdentity({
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
    })
    const aud = 'did:example:bob'
    const t1 = await identity.signToken({ payload: { sub: identity.id, aud } })
    expect(t1.payload.iss).toBe(identity.longForm)
    const t2 = await identity.signToken({ payload: { sub: identity.id, aud } })
    expect(t2.payload.iss).toBe(identity.id)
  })

  it('uses long form again for a different aud', async () => {
    const identity = await createIdentity({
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
    })
    await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:bob' } })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:alice' } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('uses long form when the payload has no aud', async () => {
    const identity = await createIdentity({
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
    })
    const t = await identity.signToken({ payload: { sub: identity.id } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('uses long form when aud is an array rather than a single DID', async () => {
    const identity = await createIdentity({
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
    })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: ['did:example:bob'] } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('an audience-less token does not consume first contact for a later aud', async () => {
    const identity = await createIdentity({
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
    })
    await identity.signToken({ payload: { sub: identity.id } })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:bob' } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('embedLongForm:false still forces short form on an audience-less payload', async () => {
    const identity = await createIdentity({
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
    })
    const t = await identity.signToken({
      payload: { sub: identity.id },
      embedLongForm: false,
    })
    expect(t.payload.iss).toBe(identity.id)
  })

  it('an audience-less token from a multi-key identity verifies with no resolver and no cache', async () => {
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
    const t = await identity.signToken({ payload: { sub: identity.id } })
    await expect(verifyToken({ payloadType: 'mutation', token: t })).resolves.toBeDefined()
  })

  it('embedLongForm:true forces long form even on repeat aud', async () => {
    const identity = await createIdentity({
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
    })
    const aud = 'did:example:bob'
    await identity.signToken({ payload: { sub: identity.id, aud } })
    const t = await identity.signToken({
      payload: { sub: identity.id, aud },
      embedLongForm: true,
    })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('embedLongForm:false forces short form even on first contact', async () => {
    const identity = await createIdentity({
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
    })
    const t = await identity.signToken({
      payload: { sub: identity.id, aud: 'did:example:bob' },
      embedLongForm: false,
    })
    expect(t.payload.iss).toBe(identity.id)
  })

  it('treats long-form and short-form of the same peer4 aud as the same peer (sentTo normalization)', async () => {
    const identity = await createIdentity({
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
    })
    const peerIdentity = await createIdentity({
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
    })
    const peerLong = peerIdentity.longForm
    const peerShort = peerIdentity.id

    const t1 = await identity.signToken({ payload: { sub: identity.id, aud: peerLong } })
    expect(t1.payload.iss).toBe(identity.longForm)

    const t2 = await identity.signToken({ payload: { sub: identity.id, aud: peerShort } })
    expect(t2.payload.iss).toBe(identity.id)
  })

  it('did:key identities always use short form (longForm === did)', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'write', alg: 'EdDSA' }],
      didMethod: 'key',
    })
    const t1 = await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:bob' } })
    expect(t1.payload.iss).toBe(identity.id)
    const t2 = await identity.signToken({
      payload: { sub: identity.id, aud: 'did:example:bob' },
      embedLongForm: true,
    })
    expect(t2.payload.iss).toBe(identity.id)
  })
})

it('names its algorithm on every signing identity', async () => {
  const signing = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
  const multi = await createIdentity({ keys: [{ purpose: 'write', alg: 'EdDSA' }] })
  for (const identity of [signing, multi]) {
    expect(identity.alg).toBe('EdDSA')
    expect((await identity.signToken({ payload: {} })).header.alg).toBe(identity.alg)
  }
})

function xwingIdentity(seed = 2) {
  return createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(seed) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
}

test('peer:4 identity with an X-Wing kem key decapsulates what was encapsulated to its document key', async () => {
  const identity = await xwingIdentity()
  expect(isKEMIdentity(identity)).toBe(true)
  const key = getAgreementKey(identity.doc)
  if (key == null) throw new Error('Missing agreement key')
  expect(key.alg).toBe('X-Wing')
  if (nobleCrypto.xwingEncapsulate == null) throw new Error('Missing X-Wing encapsulation')
  const { enc, sharedSecret } = await nobleCrypto.xwingEncapsulate({
    publicKey: key.publicKey,
    randomness: new Uint8Array(64).fill(3),
  })
  expect(await identity.decapsulate({ enc, key: key.encoded })).toEqual(sharedSecret)
})

test('refuses decapsulate for a key it does not hold', async () => {
  const identity = await xwingIdentity()
  const other = await xwingIdentity(4)
  const key = getAgreementKey(other.doc)
  if (key == null) throw new Error('Missing agreement key')
  await expect(
    identity.decapsulate({ enc: new Uint8Array(1120), key: key.encoded }),
  ).rejects.toBeInstanceOf(KEMKeyNotHeldError)
})

test('peer:4 X-Wing document stays under DEFAULT_MAX_DOC_SIZE', async () => {
  const identity = await xwingIdentity()
  expect(fromUTF(canonicalStringify(identity.doc)).length).toBeLessThan(DEFAULT_MAX_DOC_SIZE)
})

test('isKEMIdentity is false for a did:key identity', async () => {
  const identity = await createIdentity({
    didMethod: 'key',
    keys: [{ purpose: 'write', alg: 'EdDSA' }],
  })
  expect(isKEMIdentity(identity)).toBe(false)
})

test('isKEMIdentity rejects values without an identity and decapsulate function', () => {
  for (const value of [null, undefined, 1, {}, { id: 'did:example:a' }, { decapsulate() {} }]) {
    expect(isKEMIdentity(value)).toBe(false)
  }
})

test('routes X-Wing derivation and decapsulation through the identity provider', async () => {
  if (
    nobleCrypto.xwingDeriveKeyPair == null ||
    nobleCrypto.xwingDecapsulate == null ||
    nobleCrypto.xwingEncapsulate == null
  )
    throw new Error('Missing X-Wing operations')
  const derive = vi.fn(nobleCrypto.xwingDeriveKeyPair)
  const decapsulate = vi.fn(nobleCrypto.xwingDecapsulate)
  const identity = await createIdentity({
    crypto: { ...nobleCrypto, xwingDeriveKeyPair: derive, xwingDecapsulate: decapsulate },
    keys: [
      { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(2) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  const key = getAgreementKey(identity.doc)
  if (key == null) throw new Error('Missing agreement key')
  expect(derive).toHaveBeenCalledWith({ seed: new Uint8Array(32).fill(2) })
  const { enc, sharedSecret } = await nobleCrypto.xwingEncapsulate({
    publicKey: key.publicKey,
    randomness: new Uint8Array(64).fill(3),
  })
  expect(await identity.decapsulate({ enc, key: key.encoded })).toEqual(sharedSecret)
  expect(decapsulate).toHaveBeenCalledOnce()
})

test('uses noble X-Wing operations when the identity provider lacks them', async () => {
  const identity = await createIdentity({
    crypto: { ...nobleCrypto, xwingDeriveKeyPair: undefined, xwingDecapsulate: undefined },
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
  const key = getAgreementKey(identity.doc)
  if (key == null || nobleCrypto.xwingEncapsulate == null) throw new Error('Missing X-Wing key')
  const { enc, sharedSecret } = await nobleCrypto.xwingEncapsulate({
    publicKey: key.publicKey,
    randomness: new Uint8Array(64).fill(3),
  })
  expect(await identity.decapsulate({ enc, key: key.encoded })).toEqual(sharedSecret)
})
