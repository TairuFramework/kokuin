import { expect, test, vi } from 'vitest'

import {
  createIdentity,
  createPeer4DocumentMethod,
  DIDDocumentMissingError,
  decodePeer4,
  isDIDDocumentMissingError,
  isUnresolvableIssuerError,
  resolveIssuer,
  UnresolvableIssuerError,
  validatePeer4LongForm,
  verifyToken,
} from '../src/index.js'
import vectors from './fixtures/peer4-long-forms.json' with { type: 'json' }

test('reordered keys decode to the same document but fail every canonical check', () => {
  const canonical = vectors.find((entry) => entry.name === 'canonical')
  const reordered = vectors.find((entry) => entry.name === 'reordered keys')
  if (canonical === undefined || reordered === undefined) throw new Error('Missing vectors')
  expect(decodePeer4({ longForm: reordered.longForm }).doc).toEqual(
    decodePeer4({ longForm: canonical.longForm }).doc,
  )
  const validate = () => validatePeer4LongForm(reordered.longForm)
  expect(validate).toThrow(UnresolvableIssuerError)
  expect(validate).toThrow(UnresolvableIssuerError)
})

const peerIdentity = () =>
  createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })

test.each(vectors)('validatePeer4LongForm $name', ({ longForm, shortForm, valid }) => {
  if (valid) expect(validatePeer4LongForm(longForm).shortForm).toBe(shortForm)
  else expect(() => validatePeer4LongForm(longForm)).toThrow(UnresolvableIssuerError)
})

test('document method resolves a short-form issuer from the loader', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: { value: 1 }, embedLongForm: false })
  const load = vi.fn(async () => identity.longForm)
  const method = createPeer4DocumentMethod({ load })
  expect(method.method).toBe('peer')
  for (const historic of [false, true]) {
    const verified = await verifyToken({
      payloadType: 'mutation',
      token,
      methods: [method],
      historic,
    })
    expect(verified.payload.iss).toBe(identity.id)
  }
  expect(load).toHaveBeenCalledWith(identity.id)
  await expect(
    method.resolve({ did: identity.id, header: { payloadType: 'mutation' } }),
  ).resolves.toEqual(
    await method.resolve({
      did: identity.id,
      header: { ...token.header, payloadType: 'mutation' },
    }),
  )
  await expect(method.resolve({ did: identity.id, header: { kid: '#absent' } })).rejects.toThrow()
})

test('document method throws DIDDocumentMissingError when the loader has nothing', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: {}, embedLongForm: false })
  await expect(
    verifyToken({
      payloadType: 'mutation',
      token,
      methods: [createPeer4DocumentMethod({ load: async () => undefined })],
    }),
  ).rejects.toSatisfy(
    (error: unknown) =>
      isDIDDocumentMissingError(error) &&
      error.shortForm === identity.id &&
      error instanceof UnresolvableIssuerError &&
      isUnresolvableIssuerError(error),
  )
  expect(isDIDDocumentMissingError(new UnresolvableIssuerError({ message: 'unresolved' }))).toBe(
    false,
  )
  expect(isDIDDocumentMissingError(null)).toBe(false)
  expect(new DIDDocumentMissingError(identity.id).shortForm).toBe(identity.id)
})

test('document method rejects a non-canonical stored long form', async () => {
  const vector = vectors.find((entry) => entry.name === 'reordered keys')
  if (vector === undefined) throw new Error('Missing vector')
  await expect(
    resolveIssuer({
      payloadType: 'mutation',
      iss: vector.shortForm,
      methods: [createPeer4DocumentMethod({ load: async () => vector.longForm })],
    }),
  ).rejects.toSatisfy(
    (error: unknown) =>
      error instanceof UnresolvableIssuerError && !isDIDDocumentMissingError(error),
  )
})

test('document method rejects a document for another short form', async () => {
  const identity = await peerIdentity()
  const other = await peerIdentity()
  await expect(
    resolveIssuer({
      payloadType: 'mutation',
      iss: identity.id,
      methods: [createPeer4DocumentMethod({ load: async () => other.longForm })],
    }),
  ).rejects.toThrow(UnresolvableIssuerError)
})

test('long-form issuer verifies without consulting the method', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: {}, embedLongForm: true })
  const load = vi.fn(async () => undefined)
  const verified = await verifyToken({
    payloadType: 'mutation',
    token,
    methods: [createPeer4DocumentMethod({ load })],
  })
  expect(verified.payload.iss).toBe(identity.longForm)
  expect(load).not.toHaveBeenCalled()
})

test('verified peer4 tokens remain self-certifying when the registered method changes', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: {}, embedLongForm: false })
  const verified = await verifyToken({
    payloadType: 'mutation',
    token,
    methods: [createPeer4DocumentMethod({ load: async () => identity.longForm })],
  })
  const load = vi.fn(async () => undefined)
  expect(
    await verifyToken({
      payloadType: 'mutation',
      token: verified,
      methods: [createPeer4DocumentMethod({ load })],
    }),
  ).toBe(verified)
  expect(load).not.toHaveBeenCalled()
})

test('legacy resolver misses identify the missing short-form document', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: {}, embedLongForm: false })
  await expect(
    verifyToken({ payloadType: 'mutation', token, resolver: async () => undefined }),
  ).rejects.toSatisfy(
    (error: unknown) =>
      isDIDDocumentMissingError(error) &&
      error.shortForm === identity.id &&
      isUnresolvableIssuerError(error),
  )
})

test('a short-form issuer without a resolver retains the generic resolution error', async () => {
  const identity = await peerIdentity()
  const token = await identity.signToken({ payload: {}, embedLongForm: false })
  await expect(verifyToken({ payloadType: 'mutation', token })).rejects.toSatisfy(
    (error: unknown) => isUnresolvableIssuerError(error) && !isDIDDocumentMissingError(error),
  )
})
