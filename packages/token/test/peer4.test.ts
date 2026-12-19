import { canonicalStringify } from '@sozai/json'
import { describe, expect, it, vi } from 'vitest'

import { createIdentity, MAX_PEER4_LONG_FORM_LENGTH } from '../src/index.js'
import * as multibase from '../src/multibase.js'
import {
  assertDocWithinMaxSize,
  clearPeer4DecodeMemo,
  type DIDDoc,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4,
  PEER4_DECODE_MEMO_SIZE,
  validateDIDDoc,
  validatePeer4LongForm,
} from '../src/peer4.js'
import {
  DEFAULT_MAX_DOC_SIZE,
  getPeer4MaxEncodedDocLength,
  PEER4_MAX_HASH_ENCODED,
  PEER4_PREFIX,
} from '../src/peer4-limits.js'
import { deviceDocument } from './device-fixture.js'

describe('validateDIDDoc', () => {
  it('accepts a minimal valid doc', () => {
    expect(
      validateDIDDoc({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase: 'z6MkAbc' }],
        authentication: ['#key-0'],
      }),
    ).toBe(true)
  })

  it('rejects a doc missing verificationMethod', () => {
    expect(
      validateDIDDoc({
        '@context': ['https://www.w3.org/ns/did/v1'],
      }),
    ).toBe(false)
  })

  it('rejects a verificationMethod entry missing publicKeyMultibase', () => {
    expect(
      validateDIDDoc({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey' }],
      }),
    ).toBe(false)
  })

  it('accepts a doc with keyAgreement entries', () => {
    expect(
      validateDIDDoc({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [
          { id: '#key-0', type: 'Multikey', publicKeyMultibase: 'z6MkAbc' },
          { id: '#key-1', type: 'Multikey', publicKeyMultibase: 'z6LSdef' },
        ],
        authentication: ['#key-0'],
        keyAgreement: ['#key-1'],
      }),
    ).toBe(true)
  })
})

describe('encodePeer4', () => {
  const doc = deviceDocument()

  it.each([DEFAULT_MAX_DOC_SIZE - 1, DEFAULT_MAX_DOC_SIZE])(
    'round-trips a %i-byte document',
    (size) => {
      const largeDoc = { ...doc, label: '' }
      largeDoc.label = 'x'.repeat(size - Buffer.byteLength(canonicalStringify(largeDoc)))
      expect(Buffer.byteLength(canonicalStringify(largeDoc))).toBe(size)
      expect(() => assertDocWithinMaxSize(largeDoc)).not.toThrow()
      const { longForm, shortForm } = encodePeer4(largeDoc)
      expect(validatePeer4LongForm(longForm)).toEqual({ shortForm, doc: largeDoc })
    },
  )

  it('rejects a document one byte above the encodable size', () => {
    const largeDoc = { ...doc, label: '' }
    largeDoc.label = 'x'.repeat(
      DEFAULT_MAX_DOC_SIZE + 1 - Buffer.byteLength(canonicalStringify(largeDoc)),
    )
    expect(() => encodePeer4(largeDoc)).toThrow(/too large/)
  })

  it('rejects an invalid doc on encode', () => {
    expect(() => encodePeer4({ '@context': [] } as unknown as DIDDoc)).toThrow(/schema validation/)
  })

  it('produces a long form starting with did:peer:4', () => {
    const { longForm } = encodePeer4(doc)
    expect(longForm.startsWith('did:peer:4z')).toBe(true)
  })

  it('produces a short form prefix that matches the long form', () => {
    const { longForm, shortForm } = encodePeer4(doc)
    expect(longForm.startsWith(`${shortForm}:`)).toBe(true)
  })

  it('is deterministic — same doc → same long form', () => {
    const a = encodePeer4(doc)
    const b = encodePeer4({ ...doc })
    expect(a.longForm).toBe(b.longForm)
  })

  it('produces different output for different docs', () => {
    const a = encodePeer4(doc)
    const b = encodePeer4({ ...doc, authentication: [] })
    expect(a.longForm).not.toBe(b.longForm)
  })
})

describe('validatePeer4LongForm', () => {
  it('re-encodes only once per decode memo entry and returns fresh documents', () => {
    const { longForm, doc } = encodePeer4(deviceDocument())
    clearPeer4DecodeMemo()
    decodePeer4({ longForm })
    const encode = vi.spyOn(multibase, 'encodeMultibase')
    try {
      const first = validatePeer4LongForm(longForm)
      expect(encode).toHaveBeenCalledTimes(2)
      first.doc.authentication?.push('changed')
      expect(validatePeer4LongForm(longForm).doc).toEqual(doc)
      expect(encode).toHaveBeenCalledTimes(2)

      clearPeer4DecodeMemo()
      validatePeer4LongForm(longForm)
      expect(encode).toHaveBeenCalledTimes(4)
    } finally {
      encode.mockRestore()
    }
  })
})

describe('decodePeer4', () => {
  const doc = deviceDocument()

  it('decodes a long form back to the original doc', () => {
    const { longForm } = encodePeer4(doc)
    const decoded = decodePeer4({ longForm })
    expect(decoded.doc).toEqual(doc)
    expect(decoded.shortForm).toBe(longForm.split(':').slice(0, 3).join(':'))
  })

  it('reuses successful decodes for the same long form', () => {
    clearPeer4DecodeMemo()
    const { longForm } = encodePeer4(doc)
    const decode = vi.spyOn(multibase, 'decodeMultibase')

    const first = decodePeer4({ longForm })
    const second = decodePeer4({ longForm })

    expect(second).toEqual(first)
    expect(decode).toHaveBeenCalledTimes(5)
    decode.mockRestore()
  })

  it('returns a fresh doc object for each cached decode', () => {
    clearPeer4DecodeMemo()
    const { longForm } = encodePeer4(doc)

    const first = decodePeer4({ longForm })
    first.doc.authentication?.push('changed')
    const second = decodePeer4({ longForm })

    expect(second.doc).not.toBe(first.doc)
    expect(second.doc.authentication).toEqual(['#key-0'])
  })

  it('rechecks maxDocSize on a cache hit', () => {
    clearPeer4DecodeMemo()
    const { longForm } = encodePeer4(doc)
    decodePeer4({ longForm })
    const docSize = new TextEncoder().encode(JSON.stringify(doc)).length

    expect(() => decodePeer4({ longForm, maxDocSize: docSize - 1 })).toThrow(
      `did:peer:4 doc too large: ${docSize} > ${docSize - 1}`,
    )
  })

  it('does not cache hash mismatches', () => {
    clearPeer4DecodeMemo()
    const { longForm } = encodePeer4(doc)
    const idx = longForm.indexOf(':z', 'did:peer:4'.length) + 2
    const tampered = `${longForm.slice(0, idx)}A${longForm.slice(idx + 1)}`
    const decode = vi.spyOn(multibase, 'decodeMultibase')

    expect(() => decodePeer4({ longForm: tampered })).toThrow('did:peer:4 hash mismatch')
    expect(() => decodePeer4({ longForm: tampered })).toThrow('did:peer:4 hash mismatch')
    expect(decode).toHaveBeenCalledTimes(2)
    decode.mockRestore()
  })

  it('evicts the least recently used entry at the cache bound', () => {
    clearPeer4DecodeMemo()
    const longForms = Array.from(
      { length: PEER4_DECODE_MEMO_SIZE + 1 },
      (_, index) => encodePeer4({ ...doc, label: `device-${index}` }).longForm,
    )
    const decode = vi.spyOn(multibase, 'decodeMultibase')

    for (const longForm of longForms) decodePeer4({ longForm })
    const firstCallCount = decode.mock.calls.length
    const [oldest] = longForms
    if (oldest == null) throw new Error('expected a long form')
    decodePeer4({ longForm: oldest })

    // Only the hash and tagged document were evicted. The labels all share the same keys.
    expect(decode.mock.calls.length).toBe(firstCallCount + 2)
    decode.mockRestore()
  })

  it('rejects a long form with mismatched hash', () => {
    const { longForm } = encodePeer4(doc)
    const idx = longForm.indexOf(':z', 'did:peer:4'.length) + 2
    const tampered = `${longForm.slice(0, idx)}A${longForm.slice(idx + 1)}`
    expect(() => decodePeer4({ longForm: tampered })).toThrow(/hash mismatch/i)
  })

  it('rejects a short form passed to decodePeer4', () => {
    const { shortForm } = encodePeer4(doc)
    expect(() => decodePeer4({ longForm: shortForm })).toThrow(/long form/i)
  })

  it('rejects a non-peer:4 DID', () => {
    expect(() => decodePeer4({ longForm: 'did:key:z6MkAbc' })).toThrow(/Invalid did:peer:4/)
  })

  it('rejects an oversized doc', () => {
    const big = { ...doc, padding: 'x'.repeat(200) }
    const { longForm } = encodePeer4(big)
    expect(() => decodePeer4({ longForm, maxDocSize: 100 })).toThrow(/doc too large/i)
  })
})

describe('decodePeer4 bounds', () => {
  const maxEncoded = getPeer4MaxEncodedDocLength()

  const validDoc: DIDDoc = deviceDocument()

  it('decodes a document at the default byte bound within the exported DID bound', () => {
    const boundedDoc = { ...validDoc, label: '' }
    boundedDoc.label = 'x'.repeat(
      DEFAULT_MAX_DOC_SIZE - Buffer.byteLength(canonicalStringify(boundedDoc)),
    )
    expect(Buffer.byteLength(canonicalStringify(boundedDoc))).toBe(DEFAULT_MAX_DOC_SIZE)
    const { longForm } = encodePeer4(boundedDoc)
    expect(longForm.length).toBeLessThanOrEqual(MAX_PEER4_LONG_FORM_LENGTH)
    expect(decodePeer4({ longForm }).doc).toEqual(boundedDoc)
  })

  it('passes the decoder length gates at the exported bound', () => {
    const hash = `z${'1'.repeat(PEER4_MAX_HASH_ENCODED - 1)}`
    const encodedDoc = `z${'1'.repeat(maxEncoded - 1)}`
    const longForm = `${PEER4_PREFIX}${hash}:${encodedDoc}`
    expect(longForm.length).toBe(MAX_PEER4_LONG_FORM_LENGTH)
    expect(() => decodePeer4({ longForm })).toThrow('did:peer:4 hash mismatch')
    expect(() => decodePeer4({ longForm: `${longForm}1` })).toThrow(/encoded doc too large/)
  })

  it('bounds a real EdDSA and X-Wing long form', async () => {
    const identity = await createIdentity({
      didMethod: 'peer:4',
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
    expect(identity.longForm.length).toBeGreaterThan(1024)
    expect(identity.longForm.length).toBeLessThanOrEqual(MAX_PEER4_LONG_FORM_LENGTH)
    expect(decodePeer4({ longForm: identity.longForm }).doc).toEqual(identity.doc)
  })

  it('rejects an oversized hash segment before decoding it', () => {
    const longForm = `did:peer:4z${'0'.repeat(70)}:z6MkAbc`
    expect(() => decodePeer4({ longForm })).toThrow('did:peer:4 hash too large')
  })

  it('rejects an oversized encoded doc before decoding it', () => {
    const hash = `z${'1'.repeat(47)}`
    const encodedDoc = `z${'0'.repeat(maxEncoded)}`
    const longForm = `did:peer:4${hash}:${encodedDoc}`
    expect(() => decodePeer4({ longForm })).toThrow(/encoded doc too large/)
  })

  it('decodes a realistic three-key document', () => {
    const { longForm } = encodePeer4(validDoc)
    expect(decodePeer4({ longForm }).doc).toEqual(validDoc)
  })

  it('honours a smaller maxDocSize override', () => {
    const { longForm } = encodePeer4(validDoc)
    expect(() => decodePeer4({ longForm, maxDocSize: 64 })).toThrow(/too large/)
  })

  it('honours a larger maxDocSize override', () => {
    const { longForm } = encodePeer4(validDoc)
    expect(decodePeer4({ longForm, maxDocSize: 8 * 1024 }).doc).toEqual(validDoc)
  })

  it('rejects an embedded doc nested deeper than 128 levels, hash correct', () => {
    const deepDoc = `{"verificationMethod":[{"id":"#k","type":"Multikey","publicKeyMultibase":"z"}],"x":${'['.repeat(128)}${']'.repeat(128)}}`
    const tagged = new Uint8Array([0x80, 0x04, ...new TextEncoder().encode(deepDoc)])
    const encodedDoc = multibase.encodeMultibase(tagged)
    const hash = multibase.encodeMultibase(
      multibase.multihashSHA256(new TextEncoder().encode(encodedDoc)),
    )
    const longForm = `did:peer:4${hash}:${encodedDoc}`
    expect(() => decodePeer4({ longForm })).toThrow('JSON exceeds maximum nesting depth of 128')
  })
})

describe('isPeer4 / getPeer4ShortForm', () => {
  it('detects peer:4 DIDs', () => {
    expect(isPeer4('did:peer:4zAbc')).toBe(true)
    expect(isPeer4('did:key:z6Mk')).toBe(false)
  })

  it('rejects did:peer:4 without z prefix on hash', () => {
    expect(isPeer4('did:peer:40foo')).toBe(false)
    expect(isPeer4('did:peer:4')).toBe(false)
  })

  it('extracts the short form from a long form', () => {
    const { longForm, shortForm } = encodePeer4({
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [{ id: '#k', type: 'Multikey', publicKeyMultibase: 'z6Mk' }],
    })
    expect(getPeer4ShortForm(longForm)).toBe(shortForm)
    expect(getPeer4ShortForm(shortForm)).toBe(shortForm)
  })
})

describe('assertDocWithinMaxSize', () => {
  const entry = { id: '#key-0', type: 'Multikey', publicKeyMultibase: 'z6MkAbc' }

  function docWithEntries(count: number): DIDDoc {
    return {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: Array.from({ length: count }, (_, i) => ({ ...entry, id: `#key-${i}` })),
    }
  }

  it('accepts a doc under both bounds', () => {
    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [entry],
      authentication: ['#key-0'],
    }
    expect(() => assertDocWithinMaxSize(doc)).not.toThrow()
  })

  it('rejects on entry count before measuring the serialized doc', () => {
    expect(() =>
      assertDocWithinMaxSize(docWithEntries(Math.ceil(DEFAULT_MAX_DOC_SIZE / 40) + 1)),
    ).toThrow('did:peer:4 resolver doc has too many verification methods: 150 > 149')
  })

  it('scales the entry cap with maxSize', () => {
    expect(() => assertDocWithinMaxSize(docWithEntries(6), 200)).toThrow(
      'did:peer:4 resolver doc has too many verification methods: 6 > 5',
    )
  })

  it('still reports the byte-size error for a doc with few but huge entries', () => {
    const doc: DIDDoc = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [{ ...entry, publicKeyMultibase: `z${'1'.repeat(8 * 1024)}` }],
    }
    expect(() => assertDocWithinMaxSize(doc)).toThrow(/did:peer:4 resolver doc too large/)
  })
})
