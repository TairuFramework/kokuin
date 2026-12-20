import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { CODECS, encodePeer4, getDID, signingKeysOf } from '../src/index.js'
import { multiKeyDocument } from './multi-key-fixture.js'

describe('signingKeysOf', () => {
  const { publicKey } = ed25519.keygen()

  test('a did:key carries exactly its authentication key', () => {
    const did = getDID({ codec: CODECS.EdDSA, publicKey })
    expect(signingKeysOf({ did, relationship: 'authentication' })).toEqual([
      { alg: 'EdDSA', publicKey },
    ])
    expect(signingKeysOf({ did, relationship: 'assertionMethod' })).toBeNull()
  })

  test('a short-form did:peer:4 and a did:kokuin carry none', () => {
    const { shortForm } = encodePeer4(multiKeyDocument())
    for (const did of [shortForm, 'did:kokuin:abc']) {
      expect(signingKeysOf({ did, relationship: 'authentication' })).toBeNull()
    }
  })

  test('a did:key that does not decode throws', () => {
    expect(() => signingKeysOf({ did: 'did:key:z6Mk', relationship: 'authentication' })).toThrow()
  })
})
