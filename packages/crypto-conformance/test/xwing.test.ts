import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { hexToBytes } from '@noble/hashes/utils.js'
import { expect, test } from 'vitest'

import { cryptoConformance } from '../src/index.js'
import fixture from '../vectors/xwing.json' with { type: 'json' }

function firstVector<TVector>(vectors: Array<TVector>): TVector {
  const [vector] = vectors
  if (vector == null) throw new Error('missing X-Wing vector')
  return vector
}

const vector = firstVector(fixture.vectors)

const classicalProvider: CryptoProvider = {
  ...nobleCrypto,
  xwingDeriveKeyPair: undefined,
  xwingEncapsulate: undefined,
  xwingDecapsulate: undefined,
}

function cases(provider: object) {
  return cryptoConformance({ ...classicalProvider, ...provider }).filter((entry) =>
    entry.name.endsWith(vector.seed),
  )
}

test('providers without X-Wing methods have no X-Wing checks', () => {
  expect(cryptoConformance(classicalProvider).some((entry) => entry.name.startsWith('xwing'))).toBe(
    false,
  )
})

test('each optional method independently enables its vector check', async () => {
  for (const provider of [
    {
      async xwingDeriveKeyPair({ seed }: { seed: Uint8Array }) {
        expect(seed).toEqual(hexToBytes(vector.seed))
        return { secretKey: hexToBytes(vector.sk), publicKey: hexToBytes(vector.pk) }
      },
    },
    {
      async xwingEncapsulate(params: { publicKey: Uint8Array; randomness: Uint8Array }) {
        expect(params.publicKey).toEqual(hexToBytes(vector.pk))
        expect(params.randomness).toEqual(hexToBytes(vector.eseed))
        return { sharedSecret: hexToBytes(vector.ss), enc: hexToBytes(vector.ct) }
      },
    },
    {
      async xwingDecapsulate(params: { secretKey: Uint8Array; enc: Uint8Array }) {
        expect(params.secretKey).toEqual(hexToBytes(vector.sk))
        expect(params.enc).toEqual(hexToBytes(vector.ct))
        return hexToBytes(vector.ss)
      },
    },
  ]) {
    const enabled = cases(provider)
    expect(enabled).toHaveLength(1)
    await enabled[0]?.run()
  }
})

test('wrong key, encapsulation and shared-secret outputs fail conformance', async () => {
  for (const provider of [
    {
      async xwingDeriveKeyPair() {
        return { secretKey: hexToBytes(vector.sk), publicKey: new Uint8Array(1216) }
      },
    },
    {
      async xwingEncapsulate() {
        return { sharedSecret: hexToBytes(vector.ss), enc: new Uint8Array(1120) }
      },
    },
    {
      async xwingDecapsulate() {
        return new Uint8Array(32)
      },
    },
  ]) {
    const enabled = cases(provider)
    expect(enabled).toHaveLength(1)
    await expect(enabled[0]?.run()).rejects.toThrow('unexpected bytes')
  }
})

test('noble enables and passes every X-Wing vector case', async () => {
  const enabled = cryptoConformance(nobleCrypto).filter((entry) => entry.name.startsWith('xwing'))
  expect(enabled).toHaveLength(fixture.vectors.length * 3)
  for (const entry of enabled) await entry.run()
})
