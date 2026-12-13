import type {
  CryptoProvider,
  SignatureAlgorithmDescriptor,
  SignatureAlgorithmName,
  VerifyItem,
} from '@kokuin/crypto'
import { assertUnsharedBytes, nobleCrypto, signatureAlgorithms } from '@kokuin/crypto'
import { nodeCrypto } from '@kokuin/crypto-node'

import {
  loadNapiBinding,
  NAPI_ABI_VERSION,
  type NapiBinding,
  type NapiLoadFailure,
} from './binding.js'

type AssertSigningParams = { alg: SignatureAlgorithmName; seed: Uint8Array; message: Uint8Array }

type AssertVerifyingParams = {
  alg: SignatureAlgorithmName
  signature: Uint8Array
  message: Uint8Array
  publicKey: Uint8Array
}

export type NapiCrypto = CryptoProvider & {
  readonly backend: 'napi' | 'node'
  readonly failure?: NapiLoadFailure
}

export type NapiCryptoOptions = {
  binding?: NapiBinding | null
}

function assertSigning({ alg, seed, message }: AssertSigningParams): SignatureAlgorithmDescriptor {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
  assertUnsharedBytes(seed)
  assertUnsharedBytes(message)
  if (seed.length !== descriptor.privateKeyLength) throw new TypeError('Invalid private key length')
  return descriptor
}

function assertVerifying({
  alg,
  signature,
  message,
  publicKey,
}: AssertVerifyingParams): SignatureAlgorithmDescriptor {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor) throw new TypeError('Unsupported verification algorithm')
  for (const bytes of [signature, message, publicKey]) assertUnsharedBytes(bytes)
  return descriptor
}

function assertOutputLength(dkLen: number): void {
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 65536)
    throw new RangeError('Invalid blake3 output length')
}

export const BLAKE3_SYNC_BATCH_BYTES = 1024 * 1024

export const SIGN_SYNC_BATCH_ITEMS = 32

function assertResultCount<TResult>(results: Array<TResult>, count: number): Array<TResult> {
  if (results.length !== count) throw new Error('Invalid native crypto response count')
  return results
}

function napiProvider(binding: NapiBinding): CryptoProvider {
  return {
    async sign({ alg, privateKey: seed, message }) {
      const descriptor = assertSigning({ alg, seed, message })
      return binding.sign({
        algorithm: descriptor.abiID,
        privateKey: seed,
        message,
      })
    },
    async signBatch({ alg, items }) {
      const descriptor = signatureAlgorithms.get(alg)
      if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
      for (const item of items) assertSigning({ alg, seed: item.privateKey, message: item.message })
      if (items.length === 0) return []
      if (items.length <= SIGN_SYNC_BATCH_ITEMS) {
        return items.map((item) =>
          binding.sign({
            algorithm: descriptor.abiID,
            privateKey: item.privateKey,
            message: item.message,
          }),
        )
      }
      const count = items.length
      const results = await binding.signBatch(
        items.map((item) => ({
          algorithm: descriptor.abiID,
          privateKey: item.privateKey,
          message: item.message,
        })),
      )
      return assertResultCount(results, count)
    },
    async verify({ alg, signature, message, publicKey }: VerifyItem) {
      const descriptor = assertVerifying({ alg, signature, message, publicKey })
      if (alg === 'ES256') return nodeCrypto.verify({ alg, signature, message, publicKey })
      return binding.verify({
        algorithm: descriptor.abiID,
        signature,
        message,
        publicKey,
      })
    },
    async verifyBatch(items) {
      const groups = new Map<number, Array<{ index: number; item: VerifyItem }>>()
      for (const [index, item] of items.entries()) {
        const algorithm = assertVerifying(item).abiID
        const group = groups.get(algorithm) ?? []
        group.push({ index, item })
        groups.set(algorithm, group)
      }
      const results = new Array<boolean>(items.length)
      await Promise.all(
        [...groups].map(async ([algorithm, group]) => {
          const requests = group.map(({ item }) => ({
            algorithm,
            signature: item.signature,
            message: item.message,
            publicKey: item.publicKey,
          }))
          const [first] = requests
          const values =
            algorithm === 2
              ? await Promise.all(group.map(({ item }) => nodeCrypto.verify(item)))
              : requests.length === 1 && first
                ? [binding.verify(first)]
                : assertResultCount(await binding.verifyBatch(requests), group.length)
          group.forEach(({ index }, offset) => {
            const value = values[offset]
            if (value === undefined) throw new Error('Invalid native crypto response count')
            results[index] = value
          })
        }),
      )
      return results
    },
    async blake3({ input, dkLen }) {
      assertUnsharedBytes(input)
      assertOutputLength(dkLen)
      return binding.blake3({ input, length: dkLen })
    },
    async blake3Batch({ inputs, dkLen }) {
      assertOutputLength(dkLen)
      for (const input of inputs) assertUnsharedBytes(input)
      if (inputs.length === 0) return []
      const total = inputs.reduce((sum, input) => sum + input.length, 0)
      if (total <= BLAKE3_SYNC_BATCH_BYTES)
        return inputs.map((input) => binding.blake3({ input, length: dkLen }))
      const count = inputs.length
      return assertResultCount(await binding.blake3Batch({ inputs, length: dkLen }), count)
    },
  }
}

export function createNapiCrypto(options: NapiCryptoOptions = {}): NapiCrypto {
  const xwing = {
    xwingDeriveKeyPair: nobleCrypto.xwingDeriveKeyPair,
    xwingEncapsulate: nobleCrypto.xwingEncapsulate,
    xwingDecapsulate: nobleCrypto.xwingDecapsulate,
  }
  const loaded = options.binding !== undefined ? { binding: options.binding } : loadNapiBinding()
  if (loaded.binding != null && loaded.binding.ABI_VERSION !== NAPI_ABI_VERSION) {
    return { ...nodeCrypto, ...xwing, backend: 'node', failure: { reason: 'abi' } }
  }
  if (loaded.binding == null) {
    const failure = 'failure' in loaded ? loaded.failure : undefined
    return { ...nodeCrypto, ...xwing, backend: 'node', ...(failure ? { failure } : {}) }
  }
  return { ...napiProvider(loaded.binding), ...xwing, backend: 'napi' }
}
