import { agreementPath, authorityPath, recoveryPath } from '@kokuin/controller'
import { verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { resolveDerivationPath } from '../src/derivation.js'
import { HDKeyStore } from '../src/store.js'

const seed = new Uint8Array(64).fill(7)
const params = { profile: 2, gen: 3, seq: 4 }
const forbiddenPaths = [
  'm',
  "m/44'",
  "m/44'/876'",
  "m/44'/876'/0'",
  "m/44'/876'/1'",
  authorityPath(params),
  agreementPath(params),
  recoveryPath(2),
  "m/44'/876'/0'/9'",
  "m/44'/876'/1'/9'/8'",
  "m/044'/0876'/00'/2'",
]
const forbiddenKeyIDs = [
  '0',
  '1',
  '00',
  '01',
  ...forbiddenPaths.flatMap((path) => [path, path.replaceAll("'", 'h')]),
  "m/44h/876'/0h/2'",
]
const forbiddenBases = [
  { basePath: '44h', keyID: '876' },
  { basePath: "44'/876'", keyID: '0' },
  { basePath: '44h/876h', keyID: '1' },
  { basePath: "44'/876'/0'", keyID: '2' },
  { basePath: '44h/876h/1h/9h', keyID: '2' },
  { basePath: "044'/0876'/00'", keyID: '2' },
]

describe('controller derivation material is inaccessible through the store', () => {
  test.each(forbiddenKeyIDs)(
    'refuses %s at resolution and through every key accessor',
    async (keyID) => {
      const store = HDKeyStore.fromSeed({ seed })
      expect(() => resolveDerivationPath({ keyID })).toThrow(/reserved for controller derivation/)
      expect(() => store.entry(keyID)).toThrow(/reserved for controller derivation/)
      await expect(store.provideIdentity(keyID)).rejects.toThrow(
        /reserved for controller derivation/,
      )
    },
  )

  test.each(forbiddenBases)('refuses custom base $basePath with key $keyID', async (options) => {
    const store = HDKeyStore.fromSeed({ seed, basePath: options.basePath })
    expect(() => resolveDerivationPath(options)).toThrow(/reserved for controller derivation/)
    expect(() => store.entry(options.keyID)).toThrow(/reserved for controller derivation/)
    await expect(store.provideIdentity(options.keyID)).rejects.toThrow(
      /reserved for controller derivation/,
    )
  })

  test.each([
    { keyID: '2' },
    { keyID: 'm/44h/876h/2h' },
    { keyID: "m/44h/876'/2h" },
    { keyID: "m/44'/876'/10'" },
    { keyID: "m/44'/8760'/0'" },
    { keyID: '0', basePath: "45'/876'" },
    { keyID: '0', basePath: '45h/876h' },
    { keyID: '1', basePath: "44'/877'" },
  ])('allowed signing key $keyID under $basePath still works', async (options) => {
    const store = HDKeyStore.fromSeed({ seed, basePath: options.basePath })
    const entry = store.entry(options.keyID)
    expect(await entry.getAsync()).toEqual(await entry.provideAsync())
    expect(await entry.provideAsync()).toHaveLength(32)
    const canonical = HDKeyStore.fromSeed({
      seed,
      basePath: options.basePath?.replaceAll('h', "'"),
    })
    expect(await entry.provideAsync()).toEqual(
      await canonical.entry(options.keyID.replaceAll('h', "'")).provideAsync(),
    )
    const identity = await store.provideIdentity(options.keyID)
    const token = await identity.signToken({ payload: { value: 'allowed' } })
    const verified = await verifyToken({
      payloadType: 'mutation',
      token: `${token.data}.${token.signature}`,
    })
    expect(verified.payload.value).toBe('allowed')
    expect(verified.payload.iss).toBe(identity.id)
  })
})
