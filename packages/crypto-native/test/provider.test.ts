import { runInNewContext } from 'node:vm'
import { nobleCrypto, signatureAlgorithms } from '@kokuin/crypto'
import { cryptoConformance } from '@kokuin/crypto-conformance'
import { expect, test } from 'vitest'

import deriveCorpus from '../../crypto/test/fixtures/composite-derive.json' with { type: 'json' }
import { providerFor } from '../src/provider.js'

test('rejects native ABI mismatches and propagates worker failures', async () => {
  const execute = async (): Promise<Array<ArrayBuffer>> => {
    throw new Error('worker failed')
  }
  expect(() => providerFor({ abiVersion: 1, execute })).toThrow('ABI mismatch')
  const provider = providerFor({ abiVersion: 2, execute })
  await expect(provider.blake3({ input: new Uint8Array(), dkLen: 32 })).rejects.toThrow(
    'worker failed',
  )
})

test('rejects missing batch outputs and malformed verification responses', async () => {
  const empty = providerFor({ abiVersion: 2, execute: async () => [] })
  await expect(empty.blake3Batch({ inputs: [new Uint8Array()], dkLen: 32 })).rejects.toThrow(
    'response',
  )
  const malformed = providerFor({
    abiVersion: 2,
    execute: async () => [new Uint8Array([2]).buffer],
  })
  await expect(
    malformed.verify({
      alg: 'EdDSA',
      signature: new Uint8Array(64),
      message: new Uint8Array(),
      publicKey: new Uint8Array(32),
    }),
  ).rejects.toThrow('response')
})

test('validates every signing item before dispatching any seed', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => {
      throw new Error('dispatched')
    },
  })
  await expect(
    provider.signBatch({
      alg: 'EdDSA',
      items: [
        { privateKey: new Uint8Array(32), message: new Uint8Array() },
        { privateKey: new Uint8Array(31), message: new Uint8Array() },
      ],
    }),
  ).rejects.toThrow(TypeError)
})

test('signing batch membership is fixed before native dispatch', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => [new Uint8Array(64).fill(1).buffer, new Uint8Array(64).fill(2).buffer],
  })
  const items = [
    { privateKey: new Uint8Array(32), message: new Uint8Array() },
    { privateKey: new Uint8Array(32), message: new Uint8Array() },
  ]
  const operation = provider.signBatch({ alg: 'EdDSA', items })
  items.length = 0
  expect(await operation).toEqual([new Uint8Array(64).fill(1), new Uint8Array(64).fill(2)])
})

test('verification batch membership ignores later caller additions', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => [new Uint8Array([1]).buffer],
  })
  const item = {
    alg: 'EdDSA' as const,
    publicKey: new Uint8Array(32),
    signature: new Uint8Array(64),
    message: new Uint8Array(),
  }
  const items = [item]
  const operation = provider.verifyBatch(items)
  items.push(item)
  expect(await operation).toEqual([true])
})

test('hash batch membership ignores later caller removals', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => [new Uint8Array(32).fill(3).buffer],
  })
  const inputs = [new Uint8Array()]
  const operation = provider.blake3Batch({ inputs, dkLen: 32 })
  inputs.pop()
  expect(await operation).toEqual([new Uint8Array(32).fill(3)])
})

function echoProvider() {
  return providerFor({
    abiVersion: 2,
    execute: async (requests) =>
      requests.map(({ message }) => {
        return new Uint8Array(message.buffer, message.offset, message.length).slice().buffer
      }),
  })
}

test('accepts byte inputs from another realm', async () => {
  const provider = echoProvider()
  const input: Uint8Array = runInNewContext('new Uint8Array([1, 2, 3])')
  expect(input instanceof Uint8Array).toBe(false)
  expect(await provider.blake3({ input, dkLen: 3 })).toEqual(
    await provider.blake3({ input: new Uint8Array([1, 2, 3]), dkLen: 3 }),
  )
})

test('rejects shared byte inputs from any realm', async () => {
  const provider = echoProvider()
  const foreign: Uint8Array = runInNewContext('new Uint8Array(new SharedArrayBuffer(3))')
  for (const input of [new Uint8Array(new SharedArrayBuffer(3)), foreign]) {
    await expect(provider.blake3({ input, dkLen: 3 })).rejects.toThrow(
      'Expected an unshared Uint8Array',
    )
  }
})

test('refuses unshipped verification and unsupported signing before dispatch', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => {
      throw new Error('unexpected native dispatch')
    },
  })
  const message = new Uint8Array([1, 2, 3])
  const privateKey = new Uint8Array(32).fill(7)
  const item = {
    alg: 'X-TEST-BLAKE3',
    signature: new Uint8Array(96),
    message,
    publicKey: new Uint8Array(48),
  }
  await expect(provider.verify(item)).rejects.toThrow(
    new TypeError('Unsupported verification algorithm'),
  )
  await expect(provider.verifyBatch([item])).rejects.toThrow(
    new TypeError('Unsupported verification algorithm'),
  )
  for (const alg of ['X-TEST-BLAKE3', 'ES256']) {
    await expect(provider.sign({ alg, privateKey, message })).rejects.toThrow(
      new TypeError('Unsupported signing algorithm'),
    )
    await expect(provider.signBatch({ alg, items: [] })).rejects.toThrow(
      new TypeError('Unsupported signing algorithm'),
    )
  }
})

test('dispatches signature descriptor ABI IDs and decodes signing lengths', async () => {
  const algorithms: Array<number> = []
  const provider = providerFor({
    abiVersion: 2,
    execute: async (requests) =>
      requests.map((request) => {
        algorithms.push(request.algorithm)
        return request.operation === 1 ? new Uint8Array(64).buffer : new Uint8Array([1]).buffer
      }),
  })
  const privateKey = new Uint8Array(32).fill(7)
  const message = new Uint8Array([1, 2, 3])
  expect(await provider.sign({ alg: 'EdDSA', privateKey, message })).toHaveLength(64)
  expect(await provider.signBatch({ alg: 'EdDSA', items: [{ privateKey, message }] })).toEqual([
    new Uint8Array(64),
  ])
  for (const alg of ['EdDSA', 'ES256']) {
    expect(
      await provider.verify({ alg, signature: new Uint8Array(64), message, publicKey: privateKey }),
    ).toBe(true)
  }
  expect(algorithms).toEqual([
    signatureAlgorithms.get('EdDSA')?.abiID,
    signatureAlgorithms.get('EdDSA')?.abiID,
    signatureAlgorithms.get('EdDSA')?.abiID,
    signatureAlgorithms.get('ES256')?.abiID,
  ])
})

test('ABI 2 request encoding passes the complete provider contract', async () => {
  const provider = providerFor({
    abiVersion: 2,
    async execute(requests) {
      const bytes = (view: { buffer: ArrayBuffer; offset: number; length: number }) =>
        new Uint8Array(view.buffer, view.offset, view.length)
      return Promise.all(
        requests.map(async (request) => {
          const descriptor = signatureAlgorithms.descriptors.find(
            (entry) => entry.abiID === request.algorithm,
          )
          const message = bytes(request.message)
          let output: Uint8Array
          if (request.operation === 3) {
            output = await nobleCrypto.blake3({ input: message, dkLen: request.outputLength })
          } else {
            if (!descriptor) throw new Error('unknown algorithm ID')
            if (request.operation === 1) {
              output = await nobleCrypto.sign({
                alg: descriptor.name,
                privateKey: bytes(request.key),
                message,
              })
            } else {
              output = Uint8Array.of(
                Number(
                  await nobleCrypto.verify({
                    alg: descriptor.name,
                    publicKey: bytes(request.key),
                    signature: bytes(request.signature),
                    message,
                  }),
                ),
              )
            }
          }
          return output.slice().buffer
        }),
      )
    },
  })
  for (const entry of cryptoConformance(provider)) await entry.run()
})

for (const vector of deriveCorpus.vectors) {
  test(`composite derive ${vector.name}`, async () => {
    const fromHex = (value: string) => new Uint8Array(Buffer.from(value, 'hex'))
    const provider = providerFor({
      abiVersion: 2,
      execute: async (requests) => {
        expect(requests).toHaveLength(1)
        const request = requests[0]
        expect(request).toMatchObject({
          operation: 7,
          algorithm: 3,
          message: { length: 0 },
          signature: { length: 0 },
          outputLength: 0,
        })
        if (!request) throw new Error('Missing request')
        expect(new Uint8Array(request.key.buffer, request.key.offset, request.key.length)).toEqual(
          fromHex(vector.seed),
        )
        return [fromHex(vector.privateKey + vector.publicKey).buffer]
      },
    })
    if (!provider.compositeDeriveKeyPair) throw new Error('Missing composite derivation')
    expect(await provider.compositeDeriveKeyPair({ seed: fromHex(vector.seed) })).toEqual({
      privateKey: fromHex(vector.privateKey),
      publicKey: fromHex(vector.publicKey),
    })
  })
}

test('composite derive rejects invalid and shared seeds before dispatch', async () => {
  const provider = providerFor({
    abiVersion: 2,
    execute: async () => {
      throw new Error('unexpected dispatch')
    },
  })
  if (!provider.compositeDeriveKeyPair) throw new Error('Missing composite derivation')
  for (const seed of [
    new Uint8Array(31),
    new Uint8Array(33),
    new Uint8Array(new SharedArrayBuffer(32)),
  ]) {
    await expect(provider.compositeDeriveKeyPair({ seed })).rejects.toThrow(TypeError)
  }
})

test('composite derive rejects malformed native outputs', async () => {
  for (const outputs of [
    [],
    [new ArrayBuffer(2047)],
    [new ArrayBuffer(2049)],
    [new ArrayBuffer(2048), new ArrayBuffer(2048)],
  ]) {
    const provider = providerFor({ abiVersion: 2, execute: async () => outputs })
    if (!provider.compositeDeriveKeyPair) throw new Error('Missing composite derivation')
    await expect(provider.compositeDeriveKeyPair({ seed: new Uint8Array(32) })).rejects.toThrow(
      'response',
    )
  }
})
