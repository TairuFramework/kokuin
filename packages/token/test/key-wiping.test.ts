import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { expect, test } from 'vitest'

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
