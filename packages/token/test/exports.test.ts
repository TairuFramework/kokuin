import { describe, expect, it } from 'vitest'

import type {
  AgreementAlgorithm,
  AgreementKey,
  DecapsulateParams,
  KEMIdentity,
  ResolvedAgreementKey,
} from '../src/index.js'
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
    'isKEMIdentity',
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
    const key: ResolvedAgreementKey = { alg, publicKey: new Uint8Array(), encoded: 'test-key' }
    expect(key.alg).toBe('X25519')
  })
})

it('exports KEM identity and agreement key types', () => {
  const publicKey = new Uint8Array(1216)
  const key: AgreementKey = {
    alg: 'X-Wing',
    publicKey,
    encoded: token.encodeMultibase(new Uint8Array([0x81, 0x80, 0xc0, 0x01, ...publicKey])),
  }
  const params: DecapsulateParams = { enc: new Uint8Array(1120), key: key.encoded }
  const identity: KEMIdentity = {
    id: 'did:example:kem',
    decapsulate: async () => new Uint8Array(32),
  }
  expect(token.isKEMIdentity(identity)).toBe(true)
  expect(params.key).toBe(key.encoded)
})
