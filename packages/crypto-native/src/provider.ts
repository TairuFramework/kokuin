import type {
  CompositeDeriveKeyPairParams,
  CompositeKeyPair,
  CryptoProvider,
  CryptoProviderBlake3BatchParams,
  CryptoProviderBlake3Params,
  CryptoProviderSignBatchParams,
  CryptoProviderSignParams,
  SignatureAlgorithmDescriptor,
  SignatureAlgorithmName,
  SignItem,
  VerifyItem,
} from '@kokuin/crypto'
import { assertUnsharedBytes, signatureAlgorithms } from '@kokuin/crypto'

import type { ByteView, Crypto, CryptoRequest } from './Crypto.nitro.js'

const EMPTY = new Uint8Array()

function view(value: Uint8Array): ByteView {
  assertUnsharedBytes(value)
  return { buffer: value.buffer, offset: value.byteOffset, length: value.byteLength }
}

function algorithm(alg: SignatureAlgorithmName): number {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor) throw new TypeError('Unsupported verification algorithm')
  return descriptor.abiID
}

function signingRequest(descriptor: SignatureAlgorithmDescriptor, item: SignItem): CryptoRequest {
  if (item.privateKey.length !== descriptor.privateKeyLength)
    throw new TypeError('Invalid private key length')
  return {
    operation: 1,
    algorithm: descriptor.abiID,
    key: view(item.privateKey),
    message: view(item.message),
    signature: view(EMPTY),
    outputLength: 0,
  }
}

function verifyRequest(item: VerifyItem): CryptoRequest {
  return {
    operation: 2,
    algorithm: algorithm(item.alg),
    key: view(item.publicKey),
    message: view(item.message),
    signature: view(item.signature),
    outputLength: 0,
  }
}

function hashRequest(input: Uint8Array, dkLen: number): CryptoRequest {
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 65536)
    throw new RangeError('Invalid blake3 output length')
  return {
    operation: 3,
    algorithm: 0,
    key: view(EMPTY),
    message: view(input),
    signature: view(EMPTY),
    outputLength: dkLen,
  }
}

function decode(outputs: Array<ArrayBuffer>, count: number, length: number): Array<Uint8Array> {
  if (outputs.length !== count) throw new Error('Invalid native crypto response count')
  return outputs.map((buffer) => {
    if (buffer.byteLength !== length) throw new Error('Invalid native crypto response length')
    return new Uint8Array(buffer)
  })
}

function verified(bytes: Uint8Array): boolean {
  if (bytes[0] !== 0 && bytes[0] !== 1) throw new Error('Invalid native crypto response boolean')
  return bytes[0] === 1
}

export function providerFor(bridge: Pick<Crypto, 'abiVersion' | 'execute'>): CryptoProvider {
  if (bridge.abiVersion !== 2) throw new Error('Native crypto ABI mismatch')
  return {
    async compositeDeriveKeyPair({
      seed,
    }: CompositeDeriveKeyPairParams): Promise<CompositeKeyPair> {
      assertUnsharedBytes(seed)
      if (seed.length !== 32) throw new TypeError('Expected a 32-byte composite seed')
      const output = decode(
        await bridge.execute([
          {
            operation: 7,
            algorithm: 3,
            key: view(seed),
            message: view(EMPTY),
            signature: view(EMPTY),
            outputLength: 0,
          },
        ]),
        1,
        2048,
      )[0]
      if (!output) throw new Error('Missing native crypto response')
      return { privateKey: output.slice(0, 64), publicKey: output.slice(64) }
    },
    async sign({ alg, privateKey, message }: CryptoProviderSignParams): Promise<Uint8Array> {
      const descriptor = signatureAlgorithms.get(alg)
      if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
      return decode(
        await bridge.execute([signingRequest(descriptor, { privateKey, message })]),
        1,
        descriptor.signatureLength,
      )[0] as Uint8Array
    },
    async signBatch({ alg, items }: CryptoProviderSignBatchParams): Promise<Array<Uint8Array>> {
      const descriptor = signatureAlgorithms.get(alg)
      if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
      const requests = items.map((item) => signingRequest(descriptor, item))
      return decode(await bridge.execute(requests), requests.length, descriptor.signatureLength)
    },
    async verify({ alg, signature, message, publicKey }: VerifyItem): Promise<boolean> {
      return verified(
        decode(
          await bridge.execute([verifyRequest({ alg, signature, message, publicKey })]),
          1,
          1,
        )[0] as Uint8Array,
      )
    },
    async verifyBatch(items: Array<VerifyItem>): Promise<Array<boolean>> {
      const requests = items.map(verifyRequest)
      return decode(await bridge.execute(requests), requests.length, 1).map(verified)
    },
    async blake3({ input, dkLen }: CryptoProviderBlake3Params): Promise<Uint8Array> {
      return decode(await bridge.execute([hashRequest(input, dkLen)]), 1, dkLen)[0] as Uint8Array
    },
    async blake3Batch({
      inputs,
      dkLen,
    }: CryptoProviderBlake3BatchParams): Promise<Array<Uint8Array>> {
      hashRequest(EMPTY, dkLen)
      const requests = inputs.map((input) => hashRequest(input, dkLen))
      return decode(await bridge.execute(requests), requests.length, dkLen)
    },
  }
}
