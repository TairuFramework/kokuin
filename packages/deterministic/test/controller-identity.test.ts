import {
  authorityPath,
  createControllerResolver,
  createMemoryLogStore,
  deriveKeyPair,
  didFor,
  provideControllerIdentity,
} from '@kokuin/controller'
import { isControllerDID, isKEMIdentity, verifyToken } from '@kokuin/token'
import { mnemonicToSeedSync } from '@scure/bip39'
import { expect, test } from 'vitest'

import { derivePrivateKey } from '../src/derivation.js'
import { HDKeyStore } from '../src/store.js'

test('drives a controller identity end to end from a real deterministic store', async () => {
  const mnemonic = 'test test test test test test test test test test test junk'
  const store = HDKeyStore.fromMnemonic({ mnemonic })
  const seed = derivePrivateKey({ seed: mnemonicToSeedSync(mnemonic), path: "m/44'/876'/2'" })
  const logStore = createMemoryLogStore()
  const identity = await provideControllerIdentity({
    entry: store.entry('2'),
    profile: 0,
    logStore,
  })
  expect(isControllerDID(identity.id)).toBe(true)
  expect(identity.id).toBe(didFor({ seed, profile: 0 }))
  expect(isKEMIdentity(identity)).toBe(true)
  expect((await logStore.get(identity.id))?.chain).toHaveLength(1)
  expect(identity.publicKey).toEqual(
    deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    }).publicKey,
  )
  const again = await provideControllerIdentity({ entry: store.entry('2'), profile: 0, logStore })
  expect(again.id).toBe(identity.id)
  const token = await identity.signToken({ payload: { value: 'controller' } })
  expect(token.payload.iss).toBe(identity.id)
  const verified = await verifyToken({
    keyPurpose: 'authority',
    token: `${token.data}.${token.signature}`,
    methods: [createControllerResolver({ loadLog: async (did) => logStore.get(did) })],
  })
  expect(verified.payload.value).toBe('controller')
  expect(token.header.kid).toBe(
    (await again.signToken({ payload: { value: 'restored' } })).header.kid,
  )
})
