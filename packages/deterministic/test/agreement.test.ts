import {
  agreementPath,
  authorityPath,
  deriveKeyMaterial,
  deriveKeyPair,
  recoveryPath,
} from '@kokuin/controller'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { mnemonicToSeedSync } from '@scure/bip39'
import { describe, expect, test } from 'vitest'

import { HDKeyStore } from '../src/store.js'

const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
const seed = mnemonicToSeedSync(MNEMONIC)
const params = { profile: 2, gen: 3, seq: 4 }

describe('agreement seed export', () => {
  test('matches the controller X-Wing seed for the Speculos mnemonic', async () => {
    const store = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const exported = await store.exportAgreementSeed(params)
    expect(exported).toHaveLength(32)
    expect(exported).toEqual(
      deriveKeyMaterial({ seed, path: agreementPath(params), alg: 'X-Wing' }),
    )
    expect(await HDKeyStore.fromSeed({ seed }).exportAgreementSeed(params)).toEqual(exported)
  })

  test('is stable and separates every agreement index', async () => {
    const store = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const exported = await store.exportAgreementSeed(params)
    expect(await store.exportAgreementSeed(params)).toEqual(exported)
    for (const field of ['profile', 'gen', 'seq'] as const) {
      expect(
        await store.exportAgreementSeed({ ...params, [field]: params[field] + 1 }),
      ).not.toEqual(exported)
    }
  })

  test('rejects invalid indexes with the Ledger error', async () => {
    const store = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    for (const field of ['profile', 'gen', 'seq'] as const) {
      for (const value of [-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 0x80000000]) {
        await expect(store.exportAgreementSeed({ ...params, [field]: value })).rejects.toThrow(
          'Invalid agreementPath index',
        )
      }
    }
  })

  test('separates agreement material and refuses raw controller material through every accessor', async () => {
    const store = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const exported = await store.exportAgreementSeed(params)
    for (const keyID of ['2', '3', "m/44'/876'/5'"]) {
      expect(exported).not.toEqual(await store.entry(keyID).provideAsync())
    }
    expect(exported).not.toEqual(seed.slice(0, 32))
    expect(exported).not.toEqual(
      deriveKeyMaterial({ seed, path: agreementPath(params), alg: 'EdDSA' }),
    )
    for (const keyID of ['m', authorityPath(params), agreementPath(params), recoveryPath(2)]) {
      expect(() => store.entry(keyID)).toThrow(/reserved for controller derivation/)
      await expect(store.provideIdentity(keyID)).rejects.toThrow(
        /reserved for controller derivation/,
      )
    }
    expect(Object.keys(store)).toEqual([])
    expect(Object.getOwnPropertyNames(HDKeyStore.prototype).sort()).toEqual([
      'constructor',
      'entry',
      'exportAgreementSeed',
      'provideIdentity',
    ])
  })

  test('produces the controller X-Wing public key', async () => {
    const store = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const exported = await store.exportAgreementSeed(params)
    expect(xwing.keygen(exported).publicKey).toEqual(
      deriveKeyPair({ seed, path: agreementPath(params), alg: 'X-Wing' }).publicKey,
    )
  })
})
