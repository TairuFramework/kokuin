import { nobleCrypto } from '@kokuin/crypto'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { fromUTF } from '@sozai/codec'
import { canonicalStringify } from '@sozai/json'
import { describe, expect, it, test, vi } from 'vitest'

import { getAgreementKey } from '../src/did.js'
import type {
  FullIdentity,
  Identity,
  KeyAgreementIdentity,
  SigningIdentity,
} from '../src/identity.js'
import {
  createFullIdentity,
  createIdentity,
  createKeyAgreementIdentityForDID,
  createSigningIdentity,
  isFullIdentity,
  isKEMIdentity,
  isKeyAgreementIdentity,
  isSigningIdentity,
  randomIdentity,
} from '../src/identity.js'
import { DEFAULT_MAX_DOC_SIZE } from '../src/peer4-limits.js'
import { verifyToken } from '../src/token.js'

describe('identity type guards', () => {
  test('isSigningIdentity returns true for signing identity', () => {
    const identity: SigningIdentity = {
      id: 'did:key:z123',
      alg: 'EdDSA',
      publicKey: new Uint8Array(),
      signToken: async () => ({}) as never,
    }
    expect(isSigningIdentity(identity)).toBe(true)
  })

  test('isSigningIdentity returns false for plain identity', () => {
    const identity: Identity = { id: 'did:key:z123' }
    expect(isSigningIdentity(identity)).toBe(false)
  })

  test('isKeyAgreementIdentity returns true for key-agreement identity', () => {
    const identity: KeyAgreementIdentity = {
      id: 'did:key:z123',
      agreeKey: async () => new Uint8Array(),
    }
    expect(isKeyAgreementIdentity(identity)).toBe(true)
  })

  test('isKeyAgreementIdentity returns false for signing-only identity', () => {
    const identity: SigningIdentity = {
      id: 'did:key:z123',
      alg: 'EdDSA',
      publicKey: new Uint8Array(),
      signToken: async () => ({}) as never,
    }
    expect(isKeyAgreementIdentity(identity)).toBe(false)
  })

  test('isFullIdentity returns true for full identity', () => {
    const identity: FullIdentity = {
      id: 'did:key:z123',
      alg: 'EdDSA',
      publicKey: new Uint8Array(),
      signToken: async () => ({}) as never,
      agreeKey: async () => new Uint8Array(),
    }
    expect(isFullIdentity(identity)).toBe(true)
  })

  test('isFullIdentity returns false for signing-only identity', () => {
    const identity: SigningIdentity = {
      id: 'did:key:z123',
      alg: 'EdDSA',
      publicKey: new Uint8Array(),
      signToken: async () => ({}) as never,
    }
    expect(isFullIdentity(identity)).toBe(false)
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
    const verified = await verifyToken({ token })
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

describe('createFullIdentity', () => {
  test('creates a full identity from Ed25519 private key', () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const identity = createFullIdentity({ privateKey })
    expect(identity.id).toMatch(/^did:key:z/)
    expect(isFullIdentity(identity)).toBe(true)
  })

  test('same private key produces same id', () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const id1 = createFullIdentity({ privateKey })
    const id2 = createFullIdentity({ privateKey })
    expect(id2.id).toBe(id1.id)
  })
})

describe('randomIdentity', () => {
  test('generates a random identity with private key', () => {
    const identity = randomIdentity()
    expect(identity.id).toMatch(/^did:key:z/)
    expect(identity.privateKey).toBeInstanceOf(Uint8Array)
    expect(isFullIdentity(identity)).toBe(true)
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
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
      didMethod: 'peer:4',
    })
    await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:bob' } })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:alice' } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('uses long form when the payload has no aud', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
      didMethod: 'peer:4',
    })
    const t = await identity.signToken({ payload: { sub: identity.id } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('uses long form when aud is an array rather than a single DID', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
      didMethod: 'peer:4',
    })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: ['did:example:bob'] } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('an audience-less token does not consume first contact for a later aud', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
      didMethod: 'peer:4',
    })
    await identity.signToken({ payload: { sub: identity.id } })
    const t = await identity.signToken({ payload: { sub: identity.id, aud: 'did:example:bob' } })
    expect(t.payload.iss).toBe(identity.longForm)
  })

  it('embedLongForm:false still forces short form on an audience-less payload', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    const t = await identity.signToken({ payload: { sub: identity.id } })
    await expect(verifyToken({ token: t })).resolves.toBeDefined()
  })

  it('embedLongForm:true forces long form even on repeat aud', async () => {
    const identity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
      didMethod: 'peer:4',
    })
    const peerIdentity = await createIdentity({
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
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

describe('createKeyAgreementIdentityForDID', () => {
  test('binds the supplied DID and agrees on the raw X25519 scalar', async () => {
    const recipientPriv = x25519.utils.randomSecretKey()
    const did = 'did:kokuin:zExampleControllerDigest'
    const identity = createKeyAgreementIdentityForDID({ id: did, x25519PrivateKey: recipientPriv })

    expect(identity.id).toBe(did)

    const senderPriv = x25519.utils.randomSecretKey()
    const recipientPub = x25519.getPublicKey(recipientPriv)
    const senderPub = x25519.getPublicKey(senderPriv)

    const senderSecret = x25519.getSharedSecret(senderPriv, recipientPub)
    const recipientSecret = await identity.agreeKey({ ephemeralPublicKey: senderPub })
    expect(recipientSecret).toEqual(senderSecret)
  })
})

it('names its algorithm on every signing identity', async () => {
  const signing = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
  const multi = await createIdentity({ keys: [{ purpose: 'sig', alg: 'EdDSA' }] })
  for (const identity of [signing, multi]) {
    expect(identity.alg).toBe('EdDSA')
    expect((await identity.signToken({ payload: {} })).header.alg).toBe(identity.alg)
  }
})

function xwingIdentity(seed = 2) {
  return createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'sig', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(seed) },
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
  ).rejects.toThrow('key')
})

test('peer:4 X-Wing document stays under DEFAULT_MAX_DOC_SIZE', async () => {
  const identity = await xwingIdentity()
  expect(fromUTF(canonicalStringify(identity.doc)).length).toBeLessThan(DEFAULT_MAX_DOC_SIZE)
})

test('isKEMIdentity is false for an identity without an X-Wing key', async () => {
  const identity = await createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X25519' },
    ],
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
      { purpose: 'sig', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(2) },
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
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing' },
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
