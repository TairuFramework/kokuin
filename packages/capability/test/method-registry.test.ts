import { compositePublicKey, deriveCompositeKeyPair } from '@kokuin/crypto'
import type {
  DIDMethodResolverResolveHistoricParams,
  DIDMethodResolverResolveParams,
} from '@kokuin/token'
import {
  createSigningIdentityForDID,
  type DIDMethodResolver,
  type DIDString,
  randomPrivateKey,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { checkCapability, checkDelegationChain } from '../src/index.js'
import { authorityIdentity as randomIdentity } from './authority-fixture.js'

const profileDID = 'did:kokuin:zTestProfile' as DIDString

function buildProfile(): { identity: SigningIdentity; resolver: DIDMethodResolver } {
  const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
  const identity = createSigningIdentityForDID({
    alg: 'ML-DSA-65-Ed25519',
    publicKey: compositePublicKey(signingPrivateKey),
    id: profileDID,
    privateKey: signingPrivateKey,
  })
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async ({ did }: DIDMethodResolverResolveParams) => {
      if (did !== profileDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      return { alg: 'ML-DSA-65-Ed25519', publicKey: identity.publicKey }
    },
    resolveHistoric: async ({ did }: DIDMethodResolverResolveHistoricParams) => {
      if (did !== profileDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      return { alg: 'ML-DSA-65-Ed25519', publicKey: identity.publicKey }
    },
  }
  return { identity, resolver }
}

describe('DelegationChainOptions.methods', () => {
  test('checkCapability resolves a leaf capability issued by a registry-only DID', async () => {
    const { identity: root, resolver } = buildProfile()
    const peer = randomIdentity()

    const rootToPeer = await root.signToken({
      payload: {
        sub: profileDID,
        aud: peer.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const leaf = await peer.signToken({
      payload: {
        sub: profileDID,
        prc: 'foo',
        cap: [stringifyToken(rootToPeer)],
      },
    })

    await expect(
      checkCapability({
        permission: { act: 'foo', res: 'bar' },
        payload: leaf.payload,
        methods: [resolver],
      }),
    ).resolves.toBeUndefined()

    await expect(
      checkCapability({ permission: { act: 'foo', res: 'bar' }, payload: leaf.payload }),
    ).rejects.toThrow(`Unknown DID: ${profileDID}`)
  })

  test('checkDelegationChain resolves a registry-only DID deeper in the chain', async () => {
    const { identity: root, resolver } = buildProfile()
    const manager = randomIdentity()
    const peer = randomIdentity()

    const rootToManager = await root.signToken({
      payload: {
        sub: profileDID,
        aud: manager.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const managerToPeer = await manager.signToken({
      payload: {
        sub: profileDID,
        aud: peer.id,
        act: 'foo',
        res: 'bar',
      },
    })

    await expect(
      checkDelegationChain({
        payload: managerToPeer.payload,
        capabilities: [stringifyToken(rootToManager)],
        methods: [resolver],
      }),
    ).resolves.toBeUndefined()

    await expect(
      checkDelegationChain({
        payload: managerToPeer.payload,
        capabilities: [stringifyToken(rootToManager)],
      }),
    ).rejects.toThrow(profileDID)
  })

  test('checkCapability forwards the registry to every link, not just the leaf', async () => {
    const { identity: root, resolver } = buildProfile()
    const manager = randomIdentity()
    const peer = randomIdentity()

    const rootToManager = await root.signToken({
      payload: {
        sub: profileDID,
        aud: manager.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const managerToPeer = await manager.signToken({
      payload: {
        sub: profileDID,
        aud: peer.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const leaf = await peer.signToken({
      payload: {
        sub: profileDID,
        prc: 'foo',
        cap: [stringifyToken(managerToPeer), stringifyToken(rootToManager)],
      },
    })

    await expect(
      checkCapability({
        permission: { act: 'foo', res: 'bar' },
        payload: leaf.payload,
        methods: [resolver],
      }),
    ).resolves.toBeUndefined()

    await expect(
      checkCapability({ permission: { act: 'foo', res: 'bar' }, payload: leaf.payload }),
    ).rejects.toThrow(profileDID)
  })
})
