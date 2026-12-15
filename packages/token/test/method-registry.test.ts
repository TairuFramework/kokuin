import type { DIDMethodResolverResolveParams } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import type { KeySigningIdentity } from '../src/identity.js'
import { createSigningIdentity, createSigningIdentityForDID } from '../src/identity.js'
import type { DIDMethodResolver } from '../src/method.js'
import { verifyToken } from '../src/token.js'
import type { DIDString } from '../src/types.js'
import { stringifyToken } from '../src/utils.js'

const did = 'did:kokuin:zTestProfile' as DIDString

function buildProfile(): {
  identity: KeySigningIdentity
  resolver: DIDMethodResolver
} {
  const privateKey = ed25519.utils.randomSecretKey()
  const identity = createSigningIdentityForDID({
    alg: 'EdDSA',
    publicKey: ed25519.getPublicKey(privateKey),
    id: did,
    privateKey,
  })
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async ({ did: requested }: DIDMethodResolverResolveParams) => {
      if (requested !== did) {
        throw new Error(`Unknown DID: ${requested}`)
      }
      return { alg: 'EdDSA', publicKey: identity.publicKey }
    },
  }
  return { identity, resolver }
}

describe('VerifyTokenOptions.methods', () => {
  test('verifies a token object whose iss only a registered method can resolve', async () => {
    const { identity, resolver } = buildProfile()
    const token = await identity.signToken({ payload: { hello: 'world' } })

    const verified = await verifyToken({ payloadType: 'mutation', token, methods: [resolver] })
    expect(verified.payload.iss).toBe(did)
    expect(verified.verifiedPublicKey).toEqual(identity.publicKey)
  })

  test('rejects the same token object when no registry is passed', async () => {
    const { identity } = buildProfile()
    const token = await identity.signToken({ payload: { hello: 'world' } })

    await expect(verifyToken({ payloadType: 'mutation', token })).rejects.toThrow(
      `Unknown DID: ${did}`,
    )
  })

  test('verifies a compact-string token — the form capability chains carry', async () => {
    const { identity, resolver } = buildProfile()
    const compact = stringifyToken(await identity.signToken({ payload: { hello: 'world' } }))

    const verified = await verifyToken({
      payloadType: 'mutation',
      token: compact,
      methods: [resolver],
    })
    expect(verified.payload.iss).toBe(did)
    expect(verified.verifiedPublicKey).toEqual(identity.publicKey)
  })

  test('rejects the same compact-string token when no registry is passed', async () => {
    const { identity } = buildProfile()
    const compact = stringifyToken(await identity.signToken({ payload: { hello: 'world' } }))

    await expect(verifyToken({ payloadType: 'mutation', token: compact })).rejects.toThrow(
      `Unknown DID: ${did}`,
    )
  })

  test('uses the key the method resolved, not one recovered from the token', async () => {
    const { identity, resolver } = buildProfile()
    const compact = stringifyToken(await identity.signToken({ payload: { hello: 'world' } }))
    const impostor: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => {
        return {
          alg: 'EdDSA',
          publicKey: ed25519.getPublicKey(ed25519.utils.randomSecretKey()),
        }
      },
    }

    await expect(
      verifyToken({ payloadType: 'mutation', token: compact, methods: [impostor] }),
    ).rejects.toThrow('Invalid signature')
    await expect(
      verifyToken({ payloadType: 'mutation', token: compact, methods: [resolver] }),
    ).resolves.toBeDefined()
  })

  test('leaves did:key alone — a registry with no matching method is not consulted', async () => {
    const { resolver } = buildProfile()
    const identity = createSigningIdentity({ privateKey: ed25519.utils.randomSecretKey() })
    const compact = stringifyToken(await identity.signToken({ payload: { hello: 'world' } }))

    const verified = await verifyToken({
      payloadType: 'mutation',
      token: compact,
      methods: [resolver],
    })
    expect(verified.payload.iss).toBe(identity.id)
  })
})

describe('VerifyTokenOptions.historic', () => {
  function buildRotating() {
    const oldKey = ed25519.utils.randomSecretKey()
    const newKey = ed25519.utils.randomSecretKey()
    const retired = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(oldKey),
      id: did,
      privateKey: oldKey,
    })
    const current = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(newKey),
      id: did,
      privateKey: newKey,
    })
    const resolver: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async ({ did: requested }: DIDMethodResolverResolveParams) => {
        if (requested !== did) {
          throw new Error(`Unknown DID: ${requested}`)
        }
        return { alg: 'EdDSA', publicKey: current.publicKey }
      },
      resolveHistoric: async ({ did: requested, header }) => {
        if (requested !== did) {
          throw new Error(`Unknown DID: ${requested}`)
        }
        return {
          alg: 'EdDSA',
          publicKey: header.kid === '#retired' ? retired.publicKey : current.publicKey,
        }
      },
    }
    return { retired, current, resolver }
  }

  test('a token from a rotated-away key is rejected by default and accepted under the opt-in', async () => {
    const { retired, resolver } = buildRotating()
    const token = await retired.signToken({
      payload: { hello: 'world' },
      header: { kid: '#retired' },
    })

    await expect(
      verifyToken({ payloadType: 'mutation', token, methods: [resolver] }),
    ).rejects.toThrow(/Invalid signature/)
    await expect(
      verifyToken({ payloadType: 'mutation', token, methods: [resolver], historic: true }),
    ).resolves.toMatchObject({ payload: { hello: 'world' } })
  })

  test('control: a token from the current key verifies under both', async () => {
    const { current, resolver } = buildRotating()
    const token = await current.signToken({ payload: { hello: 'world' } })

    await expect(
      verifyToken({ payloadType: 'mutation', token, methods: [resolver] }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({ payloadType: 'mutation', token, methods: [resolver], historic: true }),
    ).resolves.toBeDefined()
  })

  test('a historically verified token object is re-checked when handed back without the opt-in', async () => {
    const { retired, resolver } = buildRotating()
    const token = await retired.signToken({
      payload: { hello: 'world' },
      header: { kid: '#retired' },
    })
    const verified = await verifyToken({
      payloadType: 'mutation',
      token,
      methods: [resolver],
      historic: true,
    })

    await expect(
      verifyToken({ payloadType: 'mutation', token: verified, methods: [resolver] }),
    ).rejects.toThrow(/Invalid signature/)
    await expect(
      verifyToken({
        payloadType: 'mutation',
        token: verified,
        methods: [resolver],
        historic: true,
      }),
    ).resolves.toBeDefined()
  })

  test('a strictly verified token object stays verified when re-checked historically', async () => {
    const { current, resolver } = buildRotating()
    const token = await current.signToken({ payload: { hello: 'world' } })
    const verified = await verifyToken({ payloadType: 'mutation', token, methods: [resolver] })

    await expect(
      verifyToken({
        payloadType: 'mutation',
        token: verified,
        methods: [resolver],
        historic: true,
      }),
    ).resolves.toBeDefined()
  })

  test('a serialized token is unaffected by any of this — it is verified from scratch', async () => {
    const { retired, resolver } = buildRotating()
    const token = await retired.signToken({
      payload: { hello: 'world' },
      header: { kid: '#retired' },
    })
    const wire = stringifyToken(token)

    await expect(
      verifyToken({ payloadType: 'mutation', token: wire, methods: [resolver] }),
    ).rejects.toThrow(/Invalid signature/)
    await expect(
      verifyToken({ payloadType: 'mutation', token: wire, methods: [resolver], historic: true }),
    ).resolves.toBeDefined()
  })
})
