import { describe, expect, it } from 'vitest'

import type { AgreementAlgorithm, ResolvedAgreementKey } from '../src/index.js'
import * as token from '../src/index.js'

describe('package exports', () => {
  it.each([
    'encodeMultibase',
    'decodeMultibase',
    'multihashSHA256',
    'verifyMultihash',
    'encodePeer4',
    'decodePeer4',
    'isPeer4',
    'getPeer4ShortForm',
    'validateDIDDoc',
    'createInMemoryDIDCache',
    'resolveIssuer',
    'UnresolvableIssuerError',
    'isUnresolvableIssuerError',
    'IssuerKeyNotFoundError',
    'isIssuerKeyNotFoundError',
    'createIdentity',
    'createKeyAgreementIdentity',
    'isKeyAgreementIdentity',
    'createSigningIdentityForDID',
    'decodeSignedToken',
  ])('exports %s', (name) => {
    expect((token as Record<string, unknown>)[name]).toBeDefined()
  })

  it.each([
    'concatKDF',
    'createTokenEncrypter',
    'decryptToken',
    'deriveSharedSecret',
    'encryptToken',
    'unwrapEnvelope',
    'wrapEnvelope',
    'createDecryptingIdentity',
    'isDecryptingIdentity',
    'createRotationAssertion',
    'RotationPayload',
  ])('does not export %s', (name) => {
    expect((token as Record<string, unknown>)[name]).toBeUndefined()
  })

  it('exports the agreement key resolution types from the barrel', () => {
    const alg: AgreementAlgorithm = 'X25519'
    const key: ResolvedAgreementKey = { alg, publicKey: new Uint8Array() }
    expect(key.alg).toBe('X25519')
  })
})
