import { agreementAlgorithms, createSignatureAlgorithms, signatureAlgorithms } from '@kokuin/crypto'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test, vi } from 'vitest'

import {
  CODECS,
  getAgreementKey,
  getAlgorithmAndPublicKey,
  getDID,
  getSignatureInfo,
  readDIDKey,
  resolveIssuerWithDoc,
  signingKeysOf,
} from '../src/did.js'
import { encodeMultibase } from '../src/multibase.js'
import { encodePeer4 } from '../src/peer4.js'

describe('getAlgorithmAndPublicKey()', () => {
  test('returns null for bytes shorter than any codec', () => {
    const shortBytes = new Uint8Array([0xed])
    expect(getAlgorithmAndPublicKey(shortBytes)).toBeNull()
  })

  test('returns null for empty bytes', () => {
    const empty = new Uint8Array(0)
    expect(getAlgorithmAndPublicKey(empty)).toBeNull()
  })

  test('returns algorithm and public key for valid EdDSA bytes', () => {
    const publicKey = new Uint8Array([1, 2, 3, 4])
    const codec = CODECS.EdDSA
    const bytes = new Uint8Array(codec.length + publicKey.length)
    bytes.set(codec)
    bytes.set(publicKey, codec.length)
    const result = getAlgorithmAndPublicKey(bytes)
    expect(result).not.toBeNull()
    expect(result?.[0]).toBe('EdDSA')
    expect(result?.[1]).toEqual(publicKey)
  })

  test('returns algorithm and public key for valid ES256 bytes', () => {
    const publicKey = new Uint8Array([5, 6, 7, 8])
    const codec = CODECS.ES256
    const bytes = new Uint8Array(codec.length + publicKey.length)
    bytes.set(codec)
    bytes.set(publicKey, codec.length)
    const result = getAlgorithmAndPublicKey(bytes)
    expect(result).not.toBeNull()
    expect(result?.[0]).toBe('ES256')
    expect(result?.[1]).toEqual(publicKey)
  })
})

describe('getSignatureInfo()', () => {
  test('throws for invalid DID prefix', () => {
    expect(() => getSignatureInfo('invalid:key:z123')).toThrow('Invalid DID format')
  })

  test('throws for unsupported codec', () => {
    expect(() => getSignatureInfo('did:key:z1111')).toThrow('Unsupported DID signature codec')
  })

  test('throws for EdDSA key with wrong size', () => {
    const codec = CODECS.EdDSA
    const shortKey = new Uint8Array(16)
    const did = getDID({ codec, publicKey: shortKey })
    expect(() => getSignatureInfo(did)).toThrow('Invalid public key size')
  })

  test('throws for ES256 key with wrong size', () => {
    const codec = CODECS.ES256
    const wrongKey = new Uint8Array(32)
    const did = getDID({ codec, publicKey: wrongKey })
    expect(() => getSignatureInfo(did)).toThrow('Invalid public key size')
  })

  test('accepts EdDSA key with correct size (32 bytes)', () => {
    const codec = CODECS.EdDSA
    const key = new Uint8Array(32).fill(1)
    const did = getDID({ codec, publicKey: key })
    const [alg, extractedKey] = getSignatureInfo(did)
    expect(alg).toBe('EdDSA')
    expect(extractedKey.length).toBe(32)
  })

  test('accepts ES256 key with correct size (33 bytes)', () => {
    const codec = CODECS.ES256
    const key = new Uint8Array(33).fill(2)
    const did = getDID({ codec, publicKey: key })
    const [alg, extractedKey] = getSignatureInfo(did)
    expect(alg).toBe('ES256')
    expect(extractedKey.length).toBe(33)
  })

  test('rejects an over-long did:key before decoding', () => {
    const did = `did:key:z${'0'.repeat(5_000_000)}`
    expect(() => getSignatureInfo(did)).toThrow('Invalid DID format: key too large')
  })

  test('accepts a maximum-size legitimate did:key', () => {
    const publicKey = new Uint8Array(33).fill(0xff)
    const did = getDID({ codec: CODECS.ES256, publicKey })
    expect(did.length - 'did:key:z'.length).toBe(48)
    expect(() => getSignatureInfo(did)).not.toThrow()
  })
})

describe('getDID()', () => {
  test('creates a DID string with did:key:z prefix', () => {
    const codec = CODECS.EdDSA
    const publicKey = new Uint8Array([1, 2, 3])
    const did = getDID({ codec, publicKey })
    expect(did.startsWith('did:key:z')).toBe(true)
  })

  test('round-trips through getSignatureInfo', () => {
    const codec = CODECS.EdDSA
    const publicKey = new Uint8Array(32).fill(42)
    const did = getDID({ codec, publicKey })
    const [alg, extractedKey] = getSignatureInfo(did)
    expect(alg).toBe('EdDSA')
    expect(extractedKey).toEqual(publicKey)
  })
})

describe('resolveIssuerWithDoc() resolver doc bound', () => {
  test('rejects an oversized resolver doc before the base58 encode', async () => {
    const bigDoc = {
      verificationMethod: [
        {
          id: '#key-1',
          type: 'Multikey',
          publicKeyMultibase: `z${'1'.repeat(8 * 1024)}`,
        },
      ],
      authentication: ['#key-1'],
    }
    const shortForm = 'did:peer:4zQmNotTheMatchingHash'
    const resolver = async () => bigDoc as never
    await expect(resolveIssuerWithDoc({ iss: shortForm, header: {}, resolver })).rejects.toThrow(
      'did:peer:4 resolver doc too large',
    )
  })

  test('a legitimate resolver doc still resolves', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { doc, shortForm } = encodePeer4({
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
      authentication: ['#key-0'],
    })
    const resolver = async () => doc
    await expect(
      resolveIssuerWithDoc({ iss: shortForm, header: {}, resolver }),
    ).resolves.toBeDefined()
  })
})

test('getAgreementKey skips an oversized entry for its codec but accepts a 1216-byte X-Wing key', () => {
  const publicKey = new Uint8Array(1216).fill(7)
  const encoded = encodeMultibase(new Uint8Array([0x81, 0x80, 0xc0, 0x01, ...publicKey]))
  const doc = {
    verificationMethod: [
      {
        id: '#bad',
        type: 'Multikey',
        publicKeyMultibase: encodeMultibase(
          new Uint8Array([0x81, 0x80, 0xc0, 0x01, ...new Uint8Array(1217)]),
        ),
      },
      { id: '#xwing', type: 'Multikey', publicKeyMultibase: encoded },
    ],
    keyAgreement: ['#bad', '#xwing'],
  }
  expect(getAgreementKey(doc)).toEqual({ alg: 'X-Wing', publicKey, encoded })
})

test('getAgreementKey skips a malformed entry', () => {
  const publicKey = new Uint8Array(1216).fill(7)
  const encoded = encodeMultibase(new Uint8Array([0x81, 0x80, 0xc0, 0x01, ...publicKey]))
  for (const malformed of ['', 'uabc', 'z0']) {
    expect(
      getAgreementKey({
        verificationMethod: [
          { id: '#bad', type: 'Multikey', publicKeyMultibase: malformed },
          { id: '#valid', type: 'Multikey', publicKeyMultibase: encoded },
        ],
        keyAgreement: ['#bad', '#valid'],
      }),
    ).toEqual({ alg: 'X-Wing', publicKey, encoded })
  }
})

test('getAgreementKey rethrows unexpected agreement registry errors', () => {
  const failure = new Error('Unexpected registry failure')
  const split = vi.spyOn(agreementAlgorithms, 'splitMulticodec').mockImplementation(() => {
    throw failure
  })
  try {
    expect(() =>
      getAgreementKey({
        verificationMethod: [{ id: '#key', type: 'Multikey', publicKeyMultibase: 'z1' }],
        keyAgreement: ['#key'],
      }),
    ).toThrow(failure)
  } finally {
    split.mockRestore()
  }
})

test('enforces the matching signature codec cap with a larger algorithm in the registry', async () => {
  const algorithms = createSignatureAlgorithms(
    signatureAlgorithms.descriptors.map((descriptor) => ({
      ...descriptor,
      maxEncodedKey: descriptor.name === 'EdDSA' ? 40 : 100,
    })),
  )
  const publicKey = new Uint8Array(32).fill(1)
  const did = getDID({ codec: CODECS.EdDSA, publicKey })
  expect(() => readDIDKey({ did, algorithms })).toThrow('key too large')
  const { longForm } = encodePeer4({
    verificationMethod: [
      {
        id: '#sig',
        type: 'Multikey',
        publicKeyMultibase: encodeMultibase(new Uint8Array([...CODECS.EdDSA, ...publicKey])),
      },
    ],
    authentication: ['#sig'],
  })
  await expect(resolveIssuerWithDoc({ iss: longForm, algorithms })).rejects.toThrow('key too large')
  expect(signingKeysOf({ did: longForm, algorithms })).toEqual([])
})
