import { p256 } from '@noble/curves/nist.js'
import { expect, test } from 'vitest'

import * as token from '../src/index.js'
import fixture from './fixtures/payload-matrix.json' with { type: 'json' }

const controller = token.decodeSignedToken(fixture.tokens.controller).payload.iss
const key = token.decodeSignedToken(fixture.tokens.es).payload.iss
const device = token.decodeSignedToken(fixture.tokens.write).payload.iss
const short = token.getPeer4ShortForm(device)

test('DID guards and assertions distinguish issuers', () => {
  for (const [isDID, assertDID, valid, other, another] of [
    [token.isControllerDID, token.assertControllerDID, controller, key, device],
    [token.isKeyDID, token.assertKeyDID, key, controller, device],
    [token.isDeviceDID, token.assertDeviceDID, device, controller, key],
  ] as const) {
    expect(isDID(valid)).toBe(true)
    expect(() => assertDID(valid)).not.toThrow()
    for (const invalid of [other, another, '', 'did:peer:4', 'did:peer:4x']) {
      expect(isDID(invalid)).toBe(false)
      expect(() => assertDID(invalid)).toThrow()
    }
  }
  expect(token.isPeerDID(device)).toBe(true)
  expect(token.isPeerDID('did:peer:2z')).toBe(true)
  expect(token.isPeerDID(key)).toBe(false)
  expect(token.isPeerDID(controller)).toBe(false)
  expect(token.isDeviceDID(short)).toBe(true)
  expect(token.isShortDeviceDID(short)).toBe(true)
  for (const invalid of [device, controller, key, 'did:peer:4x'])
    expect(token.isShortDeviceDID(invalid)).toBe(false)
})

test('key encodings match DID and device multikeys', () => {
  const es = token.readDIDKey({ did: key })
  expect(`did:key:${token.encodePublicKey(es)}`).toBe(key)
  const keys = token.validateDeviceDocument(fixture.doc)
  for (const role of [keys.write, keys.agreement, keys.authority]) {
    expect(fixture.doc.verificationMethod.map((m) => m.publicKeyMultibase)).toContain(
      token.encodePublicKey(role),
    )
  }
  expect(() => token.encodePublicKey({ ...es, alg: 'unknown' })).toThrow()
})

test.each(['toString', 'constructor', 'controller', 'kem', '', undefined])(
  'rejects invalid purpose %s',
  async (value) => {
    const keyPurpose = value as token.SigningKeyPurpose
    const signed = token.decodeSignedToken(fixture.tokens.classical)
    await expect(token.verifyToken({ keyPurpose, token: signed })).rejects.toThrow(
      'Invalid key purpose',
    )
    await expect(token.resolveIssuer({ keyPurpose, iss: key })).rejects.toThrow(
      'Invalid key purpose',
    )
    await expect(token.resolveIssuerWithDoc({ keyPurpose, iss: short })).rejects.toThrow(
      'Invalid key purpose',
    )
    await expect(
      token.verifySignedPayload({ ...signed, signature: new Uint8Array(), keyPurpose }),
    ).rejects.toThrow('Invalid key purpose')
    expect(() => token.resolveKidOrAuth(fixture.doc, { keyPurpose })).toThrow('Invalid key purpose')
    expect(() => token.getVerifier({ keyPurpose, algorithm: 'EdDSA' })).toThrow(
      'Invalid key purpose',
    )
  },
)

test('ES256 cannot replace the device write key or member pin', async () => {
  const es = { alg: 'ES256', publicKey: p256.getPublicKey(new Uint8Array(32).fill(8)) }
  const doc = structuredClone(fixture.doc)
  const write = doc.verificationMethod[0]
  if (!write) throw new Error('Missing write method')
  write.publicKeyMultibase = token.encodePublicKey(es)
  expect(() => token.validateDeviceDocument(doc)).toThrow('authentication')
  expect(token.MEMBER_PIN_ALGORITHMS.includes(es.alg)).toBe(false)
  const keys = [{ purpose: 'write' as const, alg: es.alg as token.KeyAlg }]
  await expect(token.createIdentity({ didMethod: 'key', keys })).rejects.toThrow('InvalidMethod')
  await expect(token.createIdentity({ keys })).rejects.toThrow()
})

test.each(['ES256', 'EdDSA'])('controller resolution rejects %s for both purposes', async (alg) => {
  const es = alg === 'ES256'
  const resolved = es
    ? token.readDIDKey({ did: key })
    : token.validateDeviceDocument(fixture.doc).write
  const methods = [
    {
      method: 'kokuin',
      async resolve() {
        return resolved
      },
    },
  ]
  const signed = es ? fixture.tokens.esController : fixture.tokens.edController
  for (const keyPurpose of ['write', 'authority'] as const) {
    await expect(token.verifyToken({ keyPurpose, token: signed, methods })).rejects.toThrow()
    await expect(token.resolveIssuer({ keyPurpose, iss: controller, methods })).rejects.toThrow()
  }
})
