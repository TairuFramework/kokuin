import {
  compositePublicKey,
  createSignatureAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { TEST_BLAKE3_DESCRIPTOR, testBlake3Sign, testBlake3Verify } from '@kokuin/test-utils'
import { ed25519 } from '@noble/curves/ed25519.js'
import { blake3 } from '@noble/hashes/blake3.js'
import { base58 } from '@scure/base'
import { fromB64U, fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { expect, it } from 'vitest'

import {
  getDID,
  getDIDForKey,
  getSignatureInfo,
  isIssuerKeyNotFoundError,
  readDIDKey,
  resolveIssuer,
  signingKeysOf,
} from '../src/did.js'
import {
  createSigningIdentity,
  createSigningIdentityForDID,
  type SigningIdentity,
} from '../src/identity.js'
import { encodeMultibase } from '../src/multibase.js'
import { type DIDDoc, encodePeer4 } from '../src/peer4.js'
import {
  createTokenGuards,
  isSignedToken,
  isVerifiedToken,
  signToken,
  verifySignedPayload,
  verifyToken,
} from '../src/token.js'
import { deviceDocument, withDeviceKeys } from './device-fixture.js'
import policyFixture from './fixtures/did-key-policy.json' with { type: 'json' }

const algorithms = createSignatureAlgorithms([
  ...SIGNATURE_ALGORITHM_DESCRIPTORS.filter(({ name }) => name !== 'ML-DSA-65-Ed25519'),
  TEST_BLAKE3_DESCRIPTOR,
])
const registryMethods = [
  {
    method: 'registry',
    async resolve() {
      return { alg: 'X-TEST-BLAKE3', publicKey }
    },
  },
]
const seed = fromUTF('test seed')
const publicKey = blake3(seed, { dkLen: 48 })

async function testToken() {
  const identity: SigningIdentity = {
    id: 'did:registry:test',
    alg: 'X-TEST-BLAKE3',
    publicKey,
    async signToken({ payload }) {
      const header = { typ: 'JWT', alg: identity.alg } as const
      const fullPayload = { ...payload, iss: identity.id }
      const data = `${b64uFromJSON(header)}.${b64uFromJSON(fullPayload)}`
      return {
        header,
        payload: fullPayload,
        data,
        signature: toB64U(testBlake3Sign({ seed, message: fromUTF(data) })),
      }
    },
  }
  const signed = await identity.signToken({ payload: {} })
  return `${signed.data}.${signed.signature}`
}

function peerDID(key: Uint8Array) {
  const bytes = new Uint8Array([...TEST_BLAKE3_DESCRIPTOR.multicodec, ...key])
  const doc: DIDDoc = withDeviceKeys({
    verificationMethod: [
      { id: '#key', type: 'Multikey', publicKeyMultibase: encodeMultibase(bytes) },
    ],
    authentication: ['#key'],
  })
  return encodePeer4(doc).longForm
}

it('verifies a token from an algorithm registered only in the test registry', async () => {
  expect(
    (
      await verifyToken({
        payloadType: 'mutation',
        methods: registryMethods,
        token: await testToken(),
        algorithms,
        verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
      })
    ).verifiedPublicKey,
  ).toEqual(publicKey)
})

it('refuses the test algorithm under the shipped registry', async () => {
  await expect(
    verifyToken({
      payloadType: 'mutation',
      methods: registryMethods,
      token: await testToken(),
      verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
    }),
  ).rejects.toThrow('Unsupported signature algorithm')
})

it('refuses the test algorithm when no verifier is registered for it', async () => {
  await expect(
    verifyToken({
      payloadType: 'mutation',
      methods: registryMethods,
      token: await testToken(),
      algorithms,
    }),
  ).rejects.toThrow('Unsupported signature algorithm')
})

it('caps encoded keys at the table maximum', async () => {
  expect(() => getSignatureInfo(`did:key:z${'2'.repeat(65)}`)).toThrow(
    'Invalid DID format: key too large',
  )
  expect(() => readDIDKey({ did: `did:key:z${'2'.repeat(81)}`, algorithms })).toThrow(
    'Invalid DID format: key too large',
  )
  expect(() => getDIDForKey({ alg: 'X-TEST-BLAKE3', publicKey, algorithms })).toThrow(
    'Unsupported DID signature codec',
  )
  const iss = peerDID(publicKey)
  await expect(resolveIssuer({ payloadType: 'mutation', iss, algorithms })).rejects.toThrow(
    'unknown-codec',
  )
  await expect(resolveIssuer({ payloadType: 'mutation', iss })).rejects.toThrow('unknown-codec')
  expect(() => signingKeysOf({ did: iss, relationship: 'authentication' })).toThrow('unknown-codec')
})

it.each(['key', 'peer:4', 'kokuin'])(
  'refuses a token whose header alg differs from the resolved key alg (%s)',
  async (method) => {
    const privateKey = new Uint8Array(32).fill(7)
    const key = ed25519.getPublicKey(privateKey)
    const doc: DIDDoc = withDeviceKeys({
      verificationMethod: [
        {
          id: '#key',
          type: 'Multikey',
          publicKeyMultibase: encodeMultibase(new Uint8Array([0xed, 1, ...key])),
        },
      ],
      authentication: ['#key'],
    })
    const iss =
      method === 'key'
        ? getDIDForKey({ alg: 'EdDSA', publicKey: key })
        : method === 'peer:4'
          ? encodePeer4(doc).longForm
          : 'did:kokuin:test'
    const data = `${b64uFromJSON({ typ: 'JWT', alg: 'ES256', kid: '#key' })}.${b64uFromJSON({ iss })}`
    const token = `${data}.${toB64U(ed25519.sign(fromUTF(data), privateKey))}`
    const methods = [
      {
        method: 'kokuin',
        async resolve() {
          return { alg: 'EdDSA', publicKey: key }
        },
      },
    ]
    const error = await verifyToken({ payloadType: 'mutation', token, methods }).then(
      () => undefined,
      (error: unknown) => error,
    )
    expect(error).toBeInstanceOf(Error)
    expect(error).toHaveProperty(
      'message',
      'Invalid token: header algorithm does not match issuer key',
    )
    expect(isIssuerKeyNotFoundError(error)).toBe(false)
  },
)

const compositeKey = compositePublicKey(new Uint8Array(64).fill(9))
const compositeDescriptor = signatureAlgorithms.get('ML-DSA-65-Ed25519')
if (compositeDescriptor === undefined) throw new Error('Missing composite algorithm')
const compositeEncoded = encodeMultibase(
  new Uint8Array([...compositeDescriptor.multicodec, ...compositeKey]),
)

it('refuses a did:key that carries a composite key', () => {
  const did = `did:key:${compositeEncoded}`
  expect(() =>
    readDIDKey({ did, algorithms: createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS) }),
  ).toThrow(policyFixture.error)
  expect(() => readDIDKey({ did })).toThrow('Invalid DID format: key too large')
})

it('refuses a composite authentication key even with a full algorithm table', async () => {
  const doc = deviceDocument()
  doc.authentication = ['#key-2']
  doc.assertionMethod = ['#key-0']
  const { longForm } = encodePeer4(doc)
  await expect(
    resolveIssuer({ payloadType: 'mutation', iss: longForm, algorithms: signatureAlgorithms }),
  ).rejects.toThrow('authentication')
  await expect(resolveIssuer({ payloadType: 'mutation', iss: longForm })).rejects.toThrow(
    'authentication',
  )
})

it('keeps the did:key length cap', () => {
  const cap = Math.max(
    ...SIGNATURE_ALGORITHM_DESCRIPTORS.filter(
      ({ name }) => name === 'EdDSA' || name === 'ES256',
    ).map(({ maxEncodedKey }) => maxEncodedKey),
  )
  expect(cap).toBe(64)
  expect(() => readDIDKey({ did: `did:key:z${'2'.repeat(cap + 1)}` })).toThrow(
    'Invalid DID format: key too large',
  )
})

it('keeps an X-Wing codec out of did:key', () => {
  const did = getDID({
    codec: new Uint8Array([0x81, 0x80, 0xc0, 0x01]),
    publicKey: new Uint8Array(1216),
  })
  expect(() => readDIDKey({ did })).toThrow('Invalid DID format: key too large')
  expect(() => getDIDForKey({ alg: 'unknown', publicKey })).toThrow(
    'Unsupported DID signature codec',
  )
})

it('keeps the @scure/base base58 bounds at 2048 bytes and 4096 characters', () => {
  expect(() => base58.encode(new Uint8Array(2049))).toThrow()
  expect(() => base58.decode('2'.repeat(4097))).toThrow()
  expect(() => base58.encode(new Uint8Array(2048))).not.toThrow()
  expect(() => base58.decode('2'.repeat(4096))).not.toThrow()
})

it('does not reuse verification under a different algorithm registry', async () => {
  const verified = await verifyToken({
    payloadType: 'mutation',
    methods: registryMethods,
    token: await testToken(),
    algorithms,
    verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
  })
  await expect(
    verifyToken({
      payloadType: 'mutation',
      methods: registryMethods,
      token: verified,
      algorithms: createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS),
      verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
    }),
  ).rejects.toThrow('Unsupported token')
})

it('uses the injected registry for signed payloads', async () => {
  const payload = { iss: 'did:registry:test' }
  const data = fromUTF('payload')
  expect(
    await verifySignedPayload({
      payloadType: 'mutation',
      methods: registryMethods,
      payload,
      header: { alg: 'X-TEST-BLAKE3' },
      data,
      signature: testBlake3Sign({ seed, message: data }),
      algorithms,
      verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
    }),
  ).toEqual(publicKey)
})

it('uses the injected registry for signed token objects', async () => {
  const verifiers = { 'X-TEST-BLAKE3': testBlake3Verify }
  const verified = await verifyToken({
    payloadType: 'mutation',
    methods: registryMethods,
    token: await testToken(),
    algorithms,
    verifiers,
  })
  expect(
    (
      await verifyToken({
        payloadType: 'mutation',
        methods: registryMethods,
        token: { ...verified },
        algorithms,
        verifiers,
      })
    ).verifiedPublicKey,
  ).toEqual(publicKey)
})

it('checks did:key lengths per algorithm', () => {
  for (const [alg, length] of [['EdDSA', 31]] as const) {
    const did = getDIDForKey({ alg, publicKey: new Uint8Array(length), algorithms })
    expect(() => readDIDKey({ did, algorithms })).toThrow('Invalid public key size')
  }
  const wideAlgorithms = createSignatureAlgorithms(
    SIGNATURE_ALGORITHM_DESCRIPTORS.map((descriptor) => ({ ...descriptor, maxEncodedKey: 100 })),
  )
  const did = getDIDForKey({ alg: 'ES256', publicKey: new Uint8Array(65) })
  expect(() => readDIDKey({ did })).toThrow('Invalid DID format: key too large')
  expect(() => readDIDKey({ did, algorithms: wideAlgorithms })).toThrow(
    'Invalid DID format: key too large',
  )
})

it('passes through a registry-only signed token without signing it again', async () => {
  const verifiers = { 'X-TEST-BLAKE3': testBlake3Verify }
  const token = await verifyToken({
    payloadType: 'mutation',
    methods: registryMethods,
    token: await testToken(),
    algorithms,
    verifiers,
  })
  const signer = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
  expect(await signToken({ token, signer, algorithms })).toBe(token)
  await expect(signToken({ token, signer })).rejects.toThrow(
    'Invalid payload: issuer does not match signer',
  )
})

it('keeps token predicates safe as array callbacks', async () => {
  const identity = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
  const signed = await identity.signToken({ payload: {} })
  const verified = await verifyToken({
    payloadType: 'mutation',
    methods: registryMethods,
    token: signed,
  })
  expect([null, signed, verified].filter(isSignedToken)).toEqual([signed, verified])
  expect([null, signed, verified].filter(isVerifiedToken)).toEqual([verified])
  const custom = await verifyToken({
    payloadType: 'mutation',
    methods: registryMethods,
    token: await testToken(),
    algorithms,
    verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
  })
  const guards = createTokenGuards({ algorithms })
  expect([null, custom].filter(guards.isSignedToken)).toEqual([custom])
  expect([null, custom].filter(guards.isVerifiedToken)).toEqual([custom])
})

it('signs with the supplied composite algorithm and public key for a custom DID', async () => {
  const privateKey = new Uint8Array(64).fill(9)
  const publicKey = compositePublicKey(privateKey)
  const identity = createSigningIdentityForDID({
    id: 'did:kokuin:test',
    alg: 'ML-DSA-65-Ed25519',
    publicKey,
    privateKey,
  })
  const token = await identity.signToken({ payload: {} })
  expect(token.header.alg).toBe('ML-DSA-65-Ed25519')
  const methods = [
    {
      method: 'kokuin',
      async resolve() {
        return { alg: identity.alg, publicKey }
      },
    },
  ]
  expect(
    (await verifyToken({ payloadType: 'controller', token, methods })).verifiedPublicKey,
  ).toEqual(publicKey)
})

it.each(policyFixture.cases)(
  'rejects composite did:key %s inputs with full tables',
  async (kind) => {
    const signed = {
      ...policyFixture.signed,
      header: { ...policyFixture.signed.header, typ: 'JWT' as const },
    }
    const signer = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
    const cached = await verifyToken({
      payloadType: 'mutation',
      token: await signer.signToken({ payload: {} }),
      algorithms: signatureAlgorithms,
    })
    Object.assign(cached, signed, { verifiedPublicKey: new Uint8Array(policyFixture.publicKey) })
    const token =
      kind === 'raw' ? `${signed.data}.${signed.signature}` : kind === 'signed' ? signed : cached
    for (const table of [
      signatureAlgorithms,
      createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS),
    ]) {
      await expect(
        verifyToken({
          payloadType: 'mutation',
          methods: registryMethods,
          token,
          algorithms: table,
        }),
      ).rejects.toThrow(
        kind === 'verified'
          ? 'Invalid token: data does not match header and payload'
          : policyFixture.error,
      )
    }
  },
)

it('rejects composite did:key decoding, resolution and creation with full tables', async () => {
  for (const table of [
    signatureAlgorithms,
    createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS),
  ]) {
    expect(() => readDIDKey({ did: policyFixture.issuer, algorithms: table })).toThrow(
      policyFixture.error,
    )
    await expect(
      resolveIssuer({ payloadType: 'mutation', iss: policyFixture.issuer, algorithms: table }),
    ).rejects.toThrow(policyFixture.error)
    expect(() =>
      getDIDForKey({ alg: 'ML-DSA-65-Ed25519', publicKey: compositeKey, algorithms: table }),
    ).toThrow('Unsupported DID signature codec')
    await expect(
      verifySignedPayload({
        payloadType: 'mutation',
        methods: registryMethods,
        ...policyFixture.signed,
        signature: fromB64U(policyFixture.signed.signature),
        algorithms: table,
      }),
    ).rejects.toThrow(policyFixture.error)
  }
})

it('keeps full-table support for valid peer documents', async () => {
  const did = encodePeer4(deviceDocument()).longForm
  const authority = signingKeysOf({ did, relationship: 'assertionMethod' })
  expect(authority?.[0]?.alg).toBe('ML-DSA-65-Ed25519')
  for (const table of [
    signatureAlgorithms,
    createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS),
  ]) {
    expect((await resolveIssuer({ payloadType: 'mutation', iss: did, algorithms: table }))[0]).toBe(
      'EdDSA',
    )
  }
})
