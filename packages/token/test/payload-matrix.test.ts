import { fromB64U } from '@sozai/codec'
import { describe, expect, test, vi } from 'vitest'

import { createDeviceIdentity, createSigningIdentity } from '../src/identity.js'
import { KeyRelationshipError } from '../src/index.js'
import type { DIDMethodResolver } from '../src/method.js'
import { PAYLOAD_SIGNER, type PayloadType } from '../src/payload-type.js'
import { decodePeer4, getPeer4ShortForm } from '../src/peer4.js'
import { createPeer4DocumentMethod } from '../src/peer4-documents.js'
import { signToken, verifySignedPayload, verifyToken } from '../src/token.js'
import { decodeSignedToken } from '../src/utils.js'
import { getVerifier } from '../src/verifier.js'
import fixture from './fixtures/payload-matrix.json' with { type: 'json' }

const methods: Array<DIDMethodResolver> = [
  {
    method: 'kokuin',
    async resolve() {
      return { alg: 'ML-DSA-65-Ed25519', publicKey: fromB64U(fixture.controllerPublicKey) }
    },
  },
]

describe('payload matrix', () => {
  for (const row of fixture.rows) {
    const payloadType = row.payloadType as PayloadType
    test(`${payloadType}: relationship, algorithm and issuer`, async () => {
      expect(PAYLOAD_SIGNER[payloadType]).toBe(row.signer)
      const right =
        row.signer === 'write'
          ? fixture.tokens.write
          : row.signer === 'controller'
            ? fixture.tokens.controller
            : fixture.tokens.authority
      const result = await verifyToken({ token: right, payloadType, methods, yield: false })
      expect(result.verifiedFor).toBe(payloadType)
      if (row.signer === 'authority') {
        const controller = await verifyToken({
          token: fixture.tokens.controller,
          payloadType,
          methods,
          yield: false,
        })
        expect(controller.verifiedFor).toBe(payloadType)
      }
      if (row.signer !== 'controller') {
        const shortToken =
          row.signer === 'write' ? fixture.tokens.shortWrite : fixture.tokens.shortAuthority
        const resolved = await verifyToken({
          token: shortToken,
          payloadType,
          resolver: async () => fixture.doc,
          yield: false,
        })
        expect(resolved.verifiedPublicKey).toEqual(result.verifiedPublicKey)
      }
      const wrong = row.signer === 'write' ? fixture.tokens.authority : fixture.tokens.write
      for (const token of [
        wrong,
        fixture.tokens.wrongKid,
        fixture.tokens.wrongAlg,
        fixture.tokens.wrongWriteAlg,
      ]) {
        await expect(verifyToken({ token, payloadType, methods, yield: false })).rejects.toThrow()
      }
      if (row.signer !== 'write') {
        await expect(
          verifyToken({ token: fixture.tokens.classical, payloadType, yield: false }),
        ).rejects.toThrow()
      } else {
        await expect(
          verifyToken({ token: fixture.tokens.classical, payloadType, yield: false }),
        ).resolves.toBeDefined()
      }
    })
  }
  test.each([
    ['mutation', 'leaf-cap', fixture.tokens.write],
    ['leaf-cap', 'mutation', fixture.tokens.authority],
  ] as const)('rechecks %s objects as %s', async (first, second, raw) => {
    const signed = decodeSignedToken(raw)
    const verified = await verifyToken({ token: signed, payloadType: first, yield: false })
    expect(await verifyToken({ token: verified, payloadType: first, yield: false })).toBe(verified)
    for (const token of [
      raw,
      signed,
      verified,
      { ...verified },
      { ...verified, verifiedFor: second },
    ]) {
      await expect(verifyToken({ token, payloadType: second, yield: false })).rejects.toThrow()
    }
  })
  test('re-resolves a cached object for a different type with the same signer kind', async () => {
    const resolver = vi.fn(async () => fixture.doc)
    const mutation = await verifyToken({
      token: fixture.tokens.shortWrite,
      payloadType: 'mutation',
      resolver,
      yield: false,
    })
    const rpc = await verifyToken({ token: mutation, payloadType: 'rpc', resolver, yield: false })
    expect(resolver).toHaveBeenCalledTimes(2)
    expect(rpc).not.toBe(mutation)
    expect(rpc.verifiedFor).toBe('rpc')
  })
  test('selects relationships through the short-form document method', async () => {
    const signed = decodeSignedToken(fixture.tokens.authority)
    const longForm = signed.payload.iss
    const { doc } = decodePeer4({ longForm })
    const method = createPeer4DocumentMethod({ load: async () => longForm })
    const shortForm = getPeer4ShortForm(longForm)
    for (const payloadType of ['mutation', 'leaf-cap'] as const) {
      const resolved = await method.resolve({
        did: shortForm,
        header: {
          kid: payloadType === 'mutation' ? doc.authentication?.[0] : doc.assertionMethod?.[0],
          payloadType,
        },
      })
      expect(resolved.alg).toBe(payloadType === 'mutation' ? 'EdDSA' : 'ML-DSA-65-Ed25519')
    }
  })
  test.each([
    ['long-form mutation', 'mutation', fixture.tokens.authority, '#key-2', 'authentication'],
    ['long-form authority', 'leaf-cap', fixture.tokens.write, '#key-0', 'assertionMethod'],
    ['short-form mutation', 'mutation', fixture.tokens.shortAuthority, '#key-2', 'authentication'],
    ['short-form authority', 'leaf-cap', fixture.tokens.shortWrite, '#key-0', 'assertionMethod'],
  ] as const)(
    'rejects a key outside the relationship: %s',
    async (_, payloadType, token, kid, relationship) => {
      const longForm = decodeSignedToken(fixture.tokens.authority).payload.iss
      const methods = [createPeer4DocumentMethod({ load: async () => longForm })]
      const verification = verifyToken({ token, payloadType, methods, yield: false })
      await expect(verification).rejects.toMatchObject({
        name: 'KeyRelationshipError',
        kid,
        payloadType,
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
      verifyToken({ token: write, payloadType: 'leaf-cap', yield: false }),
    ).rejects.toThrow()
    await expect(
      verifyToken({ token: authority, payloadType: 'mutation', yield: false }),
    ).rejects.toThrow()
  })
  test('uses the row relationship when kid is absent', async () => {
    await expect(
      verifyToken({ token: fixture.tokens.noKidWrite, payloadType: 'mutation', yield: false }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({ token: fixture.tokens.noKidAuthority, payloadType: 'leaf-cap', yield: false }),
    ).resolves.toBeDefined()
  })
})

function requiredPayloadType(): void {
  // @ts-expect-error A verifier must name its payload type.
  void verifyToken({ token: fixture.tokens.write })
  // @ts-expect-error A raw verifier must name its payload type.
  getVerifier({ algorithm: 'EdDSA' })
  // @ts-expect-error A signed payload verifier must name its payload type.
  void verifySignedPayload({ signature: new Uint8Array(), data: '', header: {}, payload: {} })
}
void requiredPayloadType
