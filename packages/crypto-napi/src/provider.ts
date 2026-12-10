import type { CryptoProvider, SignatureAlgorithmName, VerifyItem } from '@kokuin/crypto'
import { assertUnsharedBytes, nobleCrypto, signatureAlgorithms } from '@kokuin/crypto'
import { nodeCrypto } from '@kokuin/crypto-node'

import { loadNapiBinding, type NapiBinding, type NapiLoadFailure } from './binding.js'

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

function assertSigning(alg: SignatureAlgorithmName, seed: Uint8Array, message: Uint8Array): void {
  if (!signatureAlgorithms.get(alg)?.signs) throw new TypeError('Unsupported signing algorithm')
  assertUnsharedBytes(seed)
  assertUnsharedBytes(message)
  if (seed.length !== 32) throw new TypeError('Expected a 32-byte Ed25519 seed')
}

function assertVerifying({ alg, signature, message, publicKey }: AssertVerifyingParams): void {
  if (!signatureAlgorithms.get(alg)) throw new TypeError('Unsupported verification algorithm')
  for (const bytes of [signature, message, publicKey]) assertUnsharedBytes(bytes)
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
      assertSigning(alg, seed, message)
      return binding.sign({ seed, message })
    },
    async signBatch({ alg, items }) {
      if (!signatureAlgorithms.get(alg)?.signs) throw new TypeError('Unsupported signing algorithm')
      for (const item of items) assertSigning(alg, item.privateKey, item.message)
      if (items.length === 0) return []
      if (items.length <= SIGN_SYNC_BATCH_ITEMS) {
        return items.map((item) => binding.sign({ seed: item.privateKey, message: item.message }))
      }
      const count = items.length
      const results = await binding.signBatch(
        items.map((item) => ({ seed: item.privateKey, message: item.message })),
      )
      return assertResultCount(results, count)
    },
    async verify({ alg, signature, message, publicKey }: VerifyItem) {
      assertVerifying({ alg, signature, message, publicKey })
      if (alg === 'ES256')
        return await nodeCrypto.verify({
          alg,
          signature,
          message,
          publicKey,
        })
      return binding.verify({
        es256: false,
        signature,
        message,
        publicKey,
      })
    },
    async verifyBatch(items) {
      for (const item of items) {
        assertVerifying({
          alg: item.alg,
          signature: item.signature,
          message: item.message,
          publicKey: item.publicKey,
        })
      }
      const algs = items.map((item) => item.alg)
      const ed25519 = items.filter((item) => item.alg === 'EdDSA')
      const es256 = items
        .filter((item) => item.alg === 'ES256')
        .map((item) => {
          return nodeCrypto.verify({
            alg: 'ES256',
            signature: item.signature,
            message: item.message,
            publicKey: item.publicKey,
          })
        })
      const native =
        ed25519.length === 0
          ? Promise.resolve([])
          : ed25519.length === 1
            ? Promise.resolve([
                binding.verify({
                  es256: false,
                  signature: (ed25519[0] as VerifyItem).signature,
                  message: (ed25519[0] as VerifyItem).message,
                  publicKey: (ed25519[0] as VerifyItem).publicKey,
                }),
              ])
            : binding
                .verifyBatch(
                  ed25519.map((item) => ({
                    es256: false,
                    signature: item.signature,
                    message: item.message,
                    publicKey: item.publicKey,
                  })),
                )
                .then((results) => assertResultCount(results, ed25519.length))
      const [edResults, esResults] = await Promise.all([native, Promise.all(es256)])
      let ed = 0
      let es = 0
      return algs.map((alg) => {
        return alg === 'EdDSA' ? (edResults[ed++] as boolean) : (esResults[es++] as boolean)
      })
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
  if (loaded.binding == null) {
    const failure = 'failure' in loaded ? loaded.failure : undefined
    return { ...nodeCrypto, ...xwing, backend: 'node', ...(failure ? { failure } : {}) }
  }
  return { ...napiProvider(loaded.binding), ...xwing, backend: 'napi' }
}
