import { fromB64U } from '@sozai/codec'
import { describe, expect, expectTypeOf, test } from 'vitest'

import { createDeviceIdentity, createSigningIdentity } from '../src/identity.js'
import {
  type GetVerifierParams,
  KeyRelationshipError,
  type SigningKeyPurpose,
  type VerifySignedPayloadInput,
  type VerifyTokenParams,
} from '../src/index.js'
import type { DIDMethodResolver } from '../src/method.js'
import { decodePeer4, getPeer4ShortForm } from '../src/peer4.js'
import { createPeer4DocumentMethod } from '../src/peer4-documents.js'
import { signToken, verifyToken } from '../src/token.js'
import { decodeSignedToken } from '../src/utils.js'
import fixture from './fixtures/payload-matrix.json' with { type: 'json' }

const methods: Array<DIDMethodResolver> = [
  {
    method: 'kokuin',
    async resolve() {
      return { alg: 'ML-DSA-65-Ed25519', publicKey: fromB64U(fixture.controllerPublicKey) }
    },
  },
]

describe('signing purpose matrix', () => {
  for (const keyPurpose of ['write', 'authority'] as const) {
    test(keyPurpose, async () => {
      const right = fixture.tokens[keyPurpose]
      const result = await verifyToken({ token: right, keyPurpose, methods, yield: false })
      expect(result.verifiedFor).toBe(keyPurpose)
      if (keyPurpose === 'authority') {
        const controller = await verifyToken({
          token: fixture.tokens.controller,
          keyPurpose,
          methods,
          yield: false,
        })
        expect(controller.verifiedFor).toBe(keyPurpose)
      }
      const shortToken =
        keyPurpose === 'write' ? fixture.tokens.shortWrite : fixture.tokens.shortAuthority
      const resolved = await verifyToken({
        token: shortToken,
        keyPurpose,
        resolver: async () => fixture.doc,
        yield: false,
      })
      expect(resolved.verifiedPublicKey).toEqual(result.verifiedPublicKey)
      const wrong = keyPurpose === 'write' ? fixture.tokens.authority : fixture.tokens.write
      for (const token of [
        wrong,
        fixture.tokens.wrongKid,
        fixture.tokens.wrongAlg,
        fixture.tokens.wrongWriteAlg,
      ]) {
        await expect(verifyToken({ token, keyPurpose, methods, yield: false })).rejects.toThrow()
      }
      if (keyPurpose !== 'write') {
        await expect(
          verifyToken({ token: fixture.tokens.classical, keyPurpose, yield: false }),
        ).rejects.toThrow()
      } else {
        await expect(
          verifyToken({ token: fixture.tokens.classical, keyPurpose, yield: false }),
        ).resolves.toBeDefined()
      }
    })
  }
  test.each([
    ['write', 'authority', fixture.tokens.write],
    ['authority', 'write', fixture.tokens.authority],
  ] as const)('rechecks %s objects as %s', async (first, second, raw) => {
    const signed = decodeSignedToken(raw)
    const verified = await verifyToken({ token: signed, keyPurpose: first, yield: false })
    expect(await verifyToken({ token: verified, keyPurpose: first, yield: false })).toBe(verified)
    for (const token of [
      raw,
      signed,
      verified,
      { ...verified },
      { ...verified, verifiedFor: second },
    ]) {
      await expect(verifyToken({ token, keyPurpose: second, yield: false })).rejects.toThrow()
    }
  })
  test('selects relationships through the short-form document method', async () => {
    const signed = decodeSignedToken(fixture.tokens.authority)
    const longForm = signed.payload.iss
    const { doc } = decodePeer4({ longForm })
    const method = createPeer4DocumentMethod({ load: async () => longForm })
    const shortForm = getPeer4ShortForm(longForm)
    for (const keyPurpose of ['write', 'authority'] as const) {
      const resolved = await method.resolve({
        did: shortForm,
        header: {
          kid: keyPurpose === 'write' ? doc.authentication?.[0] : doc.assertionMethod?.[0],
          keyPurpose,
        },
      })
      expect(resolved.alg).toBe(keyPurpose === 'write' ? 'EdDSA' : 'ML-DSA-65-Ed25519')
    }
  })
  test.each([
    ['long-form write', 'write', fixture.tokens.authority, '#key-2', 'authentication'],
    ['long-form authority', 'authority', fixture.tokens.write, '#key-0', 'assertionMethod'],
    ['short-form write', 'write', fixture.tokens.shortAuthority, '#key-2', 'authentication'],
    ['short-form authority', 'authority', fixture.tokens.shortWrite, '#key-0', 'assertionMethod'],
  ] as const)(
    'rejects a key outside the relationship: %s',
    async (_, keyPurpose, token, kid, relationship) => {
      const longForm = decodeSignedToken(fixture.tokens.authority).payload.iss
      const methods = [createPeer4DocumentMethod({ load: async () => longForm })]
      const verification = verifyToken({ token, keyPurpose, methods, yield: false })
      await expect(verification).rejects.toMatchObject({
        name: 'KeyRelationshipError',
        kid,
        keyPurpose,
        relationship,
      })
      await expect(verification).rejects.toBeInstanceOf(KeyRelationshipError)
    },
  )
  test('the write signing helper refuses an existing authority token', async () => {
    const signer = createSigningIdentity({ privateKey: new Uint8Array(32).fill(35) })
    await expect(
      signToken({ signer, token: decodeSignedToken(fixture.tokens.authority) }),
    ).rejects.toThrow()
    const write = decodeSignedToken(fixture.tokens.write)
    expect(await signToken({ signer, token: write })).toBe(write)
  })
  test('a header cannot select a different relationship at signing time', async () => {
    const device = await createDeviceIdentity({
      writeSeed: new Uint8Array(32).fill(31),
      authoritySeed: new Uint8Array(32).fill(32),
      agreementSeed: new Uint8Array(32).fill(33),
    })
    const write = await device.signToken({
      payload: {},
      header: { kid: '#key-2', alg: 'ML-DSA-65-Ed25519' },
      yield: false,
    })
    const authority = await device.signAuthorityToken({
      payload: {},
      header: { kid: '#key-0', alg: 'EdDSA' },
      yield: false,
    })
    expect(write.header.kid).toBe('#key-0')
    expect(authority.header.kid).toBe('#key-2')
    await expect(
      verifyToken({ token: write, keyPurpose: 'authority', yield: false }),
    ).rejects.toThrow()
    await expect(
      verifyToken({ token: authority, keyPurpose: 'write', yield: false }),
    ).rejects.toThrow()
  })
  test('uses the row relationship when kid is absent', async () => {
    await expect(
      verifyToken({ token: fixture.tokens.noKidWrite, keyPurpose: 'write', yield: false }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({ token: fixture.tokens.noKidAuthority, keyPurpose: 'authority', yield: false }),
    ).resolves.toBeDefined()
  })
})

test('verification requires a signing purpose', () => {
  expectTypeOf<VerifyTokenParams<Record<string, unknown>>>()
    .toHaveProperty('keyPurpose')
    .toEqualTypeOf<SigningKeyPurpose>()
  expectTypeOf<GetVerifierParams>().toHaveProperty('keyPurpose').toEqualTypeOf<SigningKeyPurpose>()
  expectTypeOf<VerifySignedPayloadInput<Record<string, unknown>>>()
    .toHaveProperty('keyPurpose')
    .toEqualTypeOf<SigningKeyPurpose>()
})

test('issuer acceptance by signing role', async () => {
  for (const [name, expected] of [
    ['classical', [true, false]],
    ['es', [true, false]],
    ['write', [true, false]],
    ['authority', [false, true]],
    ['controller', [false, true]],
  ] as const) {
    const accepted = []
    for (const keyPurpose of ['write', 'authority'] as const) {
      accepted.push(
        await verifyToken({ token: fixture.tokens[name], keyPurpose, methods, yield: false }).then(
          () => true,
          () => false,
        ),
      )
    }
    expect(accepted, name).toEqual(expected)
  }
})
