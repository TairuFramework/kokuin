import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { expect, test } from 'vitest'

import { getAgreementKey } from '../src/did.js'
import { createIdentity, createSigningIdentity } from '../src/identity.js'
import { verifyToken } from '../src/token.js'

test.each(['single', 'multi'])(
  '%s signing overwrites its own copy and not the key of the identity',
  async (kind) => {
    const copies: Array<Uint8Array> = []
    let fail = false
    const crypto: CryptoProvider = {
      ...nobleCrypto,
      async sign(params) {
        copies.push(params.privateKey)
        if (fail) throw new Error('sign failed')
        return nobleCrypto.sign(params)
      },
    }
    const privateKey = Buffer.alloc(32, 7)
    const identity =
      kind === 'single'
        ? createSigningIdentity({ privateKey, crypto })
        : await createIdentity({ crypto, keys: [{ purpose: 'write', alg: 'EdDSA', privateKey }] })
    for (const n of [1, 2]) {
      const token = await identity.signToken({ payload: { n } })
      expect((await verifyToken({ token, keyPurpose: 'write' })).payload.n).toBe(n)
    }
    expect(copies).toHaveLength(2)
    expect.soft(copies.every((key) => key.every((byte) => byte === 0))).toBe(true)
    fail = true
    await expect(identity.signToken({ payload: {} })).rejects.toThrow('sign failed')
    expect(copies).toHaveLength(3)
    expect(privateKey.every((byte) => byte === 7)).toBe(true)
    expect(copies.every((key) => key.every((byte) => byte === 0))).toBe(true)
  },
)

test('multi-key decapsulation clears temporary keys on success and failure', async () => {
  const derive = nobleCrypto.xwingDeriveKeyPair
  const open = nobleCrypto.xwingDecapsulate
  if (!derive || !open || !nobleCrypto.xwingEncapsulate) throw new Error('missing provider')
  const copies: Array<Uint8Array> = []
  let fail = ''
  const identity = await createIdentity({
    crypto: {
      ...nobleCrypto,
      async xwingDeriveKeyPair(params) {
        copies.push(params.seed)
        if (fail === 'derive') throw new Error(fail)
        const pair = await derive(params)
        copies.push(pair.secretKey)
        return pair
      },
      async xwingDecapsulate(params) {
        if (fail === 'open') throw new Error(fail)
        return open(params)
      },
    },
    keys: [
      { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
      { purpose: 'kem', alg: 'X-Wing', privateKey: Buffer.alloc(32, 2) },
      { purpose: 'authority', alg: 'ML-DSA-65-Ed25519', privateKey: new Uint8Array(64).fill(3) },
    ],
  })
  expect(copies).toHaveLength(2)
  expect(copies[0]?.every((byte) => byte === 2)).toBe(true)
  expect(copies[1]?.every((byte) => byte === 0)).toBe(true)
  const key = getAgreementKey(identity.doc)
  if (!key) throw new Error('missing agreement key')
  const { enc, sharedSecret } = await nobleCrypto.xwingEncapsulate({
    publicKey: key.publicKey,
    randomness: new Uint8Array(64).fill(4),
  })
  for (fail of ['', 'derive', 'open', '']) {
    copies.length = 0
    const result = identity.decapsulate({ enc, key: key.encoded })
    if (fail) await expect(result).rejects.toThrow(fail)
    else expect(await result).toEqual(sharedSecret)
    expect(copies).toHaveLength(fail === 'derive' ? 1 : 2)
    expect.soft(copies.every((key) => key.every((byte) => byte === 0))).toBe(true)
  }
})
