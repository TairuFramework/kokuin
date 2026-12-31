import { nobleCrypto } from '@kokuin/crypto'
import { fromUTF, toB64U } from '@sozai/codec'
import { canonicalStringify } from '@sozai/json'
import { describe, expect, test, vi } from 'vitest'

import { getAgreementKey, getDIDForKey, resolveIssuer, signingKeysOf } from '../src/did.js'
import { createIdentity, createMultiKeyIdentity } from '../src/identity.js'
import { decodeMultibase, encodeMultibase, multihashSHA256 } from '../src/multibase.js'
import {
  type DIDDoc,
  decodePeer4,
  encodePeer4,
  MalformedDocumentError,
  validateMultiKeyDocument,
} from '../src/peer4.js'
import { DEFAULT_MAX_DOC_SIZE, MAX_PEER4_LONG_FORM_LENGTH } from '../src/peer4-limits.js'
import fixtures from './fixtures/multi-key-documents.json' with { type: 'json' }

function unboundedBase58(bytes: Uint8Array): string {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  let value = BigInt(`0x${Buffer.from(bytes).toString('hex')}`)
  let out = ''
  while (value > 0n) {
    out = alphabet[Number(value % 58n)] + out
    value /= 58n
  }
  return out
}
const valid = fixtures[0]
if (valid == null) throw new Error('Missing valid document')
const doc: DIDDoc = valid.doc
function uncheckedLongForm(value: DIDDoc): string {
  const encoded = `z${unboundedBase58(new Uint8Array([0x80, 0x04, ...fromUTF(canonicalStringify(value))]))}`
  return `did:peer:4${encodeMultibase(multihashSHA256(fromUTF(encoded)))}:${encoded}`
}

describe('multi-key documents', () => {
  test.each(fixtures)('$name', (fixture) => {
    if (fixture.expected) {
      const keys = validateMultiKeyDocument(fixture.doc)
      for (const purpose of ['write', 'authority', 'agreement'] as const) {
        expect(Buffer.from(keys[purpose].publicKey).toString('hex')).toBe(fixture.expected[purpose])
      }
    } else {
      expect(() => validateMultiKeyDocument(fixture.doc)).toThrow(MalformedDocumentError)
      expect(() => validateMultiKeyDocument(fixture.doc)).toThrow(
        expect.objectContaining({
          code: 'KK02',
          reason: 'MALFORMED_DOCUMENT',
          detail: fixture.reason,
          message: fixture.reason,
          data: { reason: 'MALFORMED_DOCUMENT', detail: fixture.reason },
        }),
      )
      expect(() => decodePeer4({ longForm: uncheckedLongForm(fixture.doc) })).toThrow(
        fixture.reason,
      )
      expect(() => getAgreementKey(fixture.doc)).toThrow(fixture.reason)
    }
  })

  test('resolves only the requested signing relationship', () => {
    const { longForm, shortForm } = encodePeer4(doc)
    const keys = validateMultiKeyDocument(doc)
    expect(signingKeysOf({ did: longForm, relationship: 'assertionMethod' })).toEqual([
      keys.authority,
    ])
    expect(signingKeysOf({ did: longForm, relationship: 'authentication' })).toEqual([keys.write])
    expect(signingKeysOf({ did: longForm, relationship: 'keyAgreement' })).toBeNull()
    expect(signingKeysOf({ did: shortForm, relationship: 'authentication' })).toBeNull()
    const did = getDIDForKey(keys.write)
    expect(signingKeysOf({ did, relationship: 'assertionMethod' })).toBeNull()
    expect(signingKeysOf({ did, relationship: 'authentication' })).toEqual([keys.write])
  })

  test('rejects malformed resolver answers', async () => {
    const malformed = fixtures.find((fixture) => fixture.reason === 'unknown-codec')
    if (!malformed) throw new Error('Missing malformed fixture')
    const longForm = uncheckedLongForm(malformed.doc)
    const shortForm = longForm.slice(0, longForm.indexOf(':', 10))
    await expect(
      resolveIssuer({
        keyPurpose: 'write',
        iss: shortForm,
        resolver: async () => malformed.doc,
      }),
    ).rejects.toThrow('unknown-codec')
  })

  test('round-trips the realistic document at the new byte limit and refuses limit plus one', () => {
    expect(Buffer.byteLength(canonicalStringify(doc))).toBe(4756)
    expect(DEFAULT_MAX_DOC_SIZE).toBe(5952)
    expect(MAX_PEER4_LONG_FORM_LENGTH).toBe(8215)
    const padded = { ...doc, label: '' }
    padded.label = 'x'.repeat(DEFAULT_MAX_DOC_SIZE - Buffer.byteLength(canonicalStringify(padded)))
    const encoded = encodePeer4(padded)
    expect(decodePeer4({ longForm: encoded.longForm }).doc).toEqual(padded)
    expect(encoded.longForm.length).toBeLessThanOrEqual(MAX_PEER4_LONG_FORM_LENGTH)
    const oversized = { ...padded, label: `${padded.label}x` }
    expect(() => encodePeer4(oversized)).toThrow()
    expect(() => decodePeer4({ longForm: uncheckedLongForm(oversized) })).toThrow(/too large/)
    expect(() => encodeMultibase(new Uint8Array(DEFAULT_MAX_DOC_SIZE + 3))).toThrow(
      'invalid length',
    )
    expect(() =>
      decodeMultibase(`z${'2'.repeat(Math.ceil((DEFAULT_MAX_DOC_SIZE + 2) * 1.38) + 1)}`),
    ).toThrow('invalid length')
  })
})

const seeds = {
  writeSeed: new Uint8Array(32).fill(1),
  agreementSeed: new Uint8Array(32).fill(2),
  authoritySeed: new Uint8Array(32).fill(3),
}

test('creates a peer with independent keys and signs authority with the assertion fragment', async () => {
  const identity = await createMultiKeyIdentity(seeds)
  expect(identity.doc).toEqual(doc)
  const keys = validateMultiKeyDocument(identity.doc)
  expect(identity).not.toHaveProperty('publicKey')
  expect(identity).not.toHaveProperty('privateKey')
  expect(keys.authority.publicKey.subarray(1952)).not.toEqual(keys.write.publicKey)
  const token = await identity.signAuthorityToken({ payload: {} })
  expect(token.header).toMatchObject({
    alg: 'ML-DSA-65-Ed25519',
    kid: identity.doc.assertionMethod?.[0],
  })
  expect(
    await nobleCrypto.verify({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: keys.authority.publicKey,
      message: fromUTF(token.data),
      signature: Uint8Array.from(Buffer.from(token.signature, 'base64url')),
    }),
  ).toBe(true)
  const write = await identity.signToken({ payload: {} })
  expect(write.header).toMatchObject({ alg: 'EdDSA', kid: identity.doc.authentication?.[0] })
  await expect(
    identity.signToken({ payload: {}, kid: identity.authorityKey?.fragment }),
  ).rejects.toThrow()
  expect(toB64U(keys.write.publicKey)).not.toBe(toB64U(keys.authority.publicKey.subarray(1952)))
})

test('uses provider composite derivation and software fallback with identical results', async () => {
  const derive = vi.fn(nobleCrypto.compositeDeriveKeyPair)
  const native = await createMultiKeyIdentity({
    ...seeds,
    crypto: { ...nobleCrypto, compositeDeriveKeyPair: derive },
  })
  expect(derive).toHaveBeenCalledWith({ seed: seeds.authoritySeed })
  const fallback = await createMultiKeyIdentity({
    ...seeds,
    crypto: { ...nobleCrypto, compositeDeriveKeyPair: undefined },
  })
  expect(native.doc).toEqual(fallback.doc)
})

test('did:key has no authority key and incomplete peer documents are refused', async () => {
  const identity = await createIdentity({ keys: [{ purpose: 'write', alg: 'EdDSA' }] })
  expect(identity.authorityKey).toBeNull()
  await expect(identity.signAuthorityToken({ payload: {} })).rejects.toThrow()
  await expect(
    createIdentity({ didMethod: 'peer:4', keys: [{ purpose: 'write', alg: 'EdDSA' }] }),
  ).rejects.toThrow()
})
