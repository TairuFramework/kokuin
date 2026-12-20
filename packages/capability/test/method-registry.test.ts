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
    const device = randomIdentity()

    const rootToDevice = await root.signToken({
      payload: {
        sub: profileDID,
        aud: device.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const leaf = await device.signToken({
      payload: {
        sub: profileDID,
        prc: 'foo',
        cap: [stringifyToken(rootToDevice)],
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
    const device = randomIdentity()

    const rootToManager = await root.signToken({
      payload: {
        sub: profileDID,
        aud: manager.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const managerToDevice = await manager.signToken({
      payload: {
        sub: profileDID,
        aud: device.id,
        act: 'foo',
        res: 'bar',
      },
    })

    await expect(
      checkDelegationChain({
        payload: managerToDevice.payload,
        capabilities: [stringifyToken(rootToManager)],
        methods: [resolver],
      }),
    ).resolves.toBeUndefined()

    await expect(
      checkDelegationChain({
        payload: managerToDevice.payload,
        capabilities: [stringifyToken(rootToManager)],
      }),
    ).rejects.toThrow(profileDID)
  })

  test('checkCapability forwards the registry to every link, not just the leaf', async () => {
    const { identity: root, resolver } = buildProfile()
    const manager = randomIdentity()
    const device = randomIdentity()

    const rootToManager = await root.signToken({
      payload: {
        sub: profileDID,
        aud: manager.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const managerToDevice = await manager.signToken({
      payload: {
        sub: profileDID,
        aud: device.id,
        act: 'foo',
        res: 'bar',
      },
    })
    const leaf = await device.signToken({
      payload: {
        sub: profileDID,
        prc: 'foo',
        cap: [stringifyToken(managerToDevice), stringifyToken(rootToManager)],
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
