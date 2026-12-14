import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { blake3 } from '@noble/hashes/blake3.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'

import { type SignatureAlgorithmName, signatureAlgorithms } from './algorithms.js'
import { assertUnsharedBytes } from './bytes.js'
import { compositeSign, compositeVerify, deriveCompositeKeyPair } from './composite.js'
import { strictEd25519Verify } from './ed25519.js'
import type { CryptoProvider, VerifyItem } from './types.js'

type SignParams = { alg: SignatureAlgorithmName; seed: Uint8Array; message: Uint8Array }

function sign({ alg, seed, message }: SignParams): Uint8Array {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
  assertUnsharedBytes(seed)
  assertUnsharedBytes(message)
  if (seed.length !== descriptor.privateKeyLength) throw new TypeError('Invalid private key length')
  if (alg === 'ML-DSA-65-Ed25519') return compositeSign({ privateKey: seed, message })
  return ed25519.sign(message, seed)
}

function verify({ alg, signature, message, publicKey }: VerifyItem): boolean {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor) throw new TypeError('Unsupported verification algorithm')
  for (const bytes of [signature, message, publicKey]) assertUnsharedBytes(bytes)
  if (
    signature.length !== descriptor.signatureLength ||
    !descriptor.verifyKeyLengths.includes(publicKey.length)
  )
    return false
  try {
    if (alg === 'ML-DSA-65-Ed25519') return compositeVerify({ signature, message, publicKey })
    if (alg === 'EdDSA') {
      return strictEd25519Verify({ signature, message, publicKey })
    }
    if (alg !== 'ES256') throw new TypeError('Unsupported verification algorithm')
    if (
      !(
        (publicKey.length === 33 && (publicKey[0] === 2 || publicKey[0] === 3)) ||
        (publicKey.length === 65 && publicKey[0] === 4)
      )
    )
      return false
    return p256.verify(signature, message, publicKey, {
      lowS: true,
      prehash: true,
      format: 'compact',
    })
  } catch {
    return false
  }
}

function assertOutputLength(dkLen: number): void {
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 65536)
    throw new RangeError('Invalid blake3 output length')
}

function hash(input: Uint8Array, dkLen: number): Uint8Array {
  assertUnsharedBytes(input)
  assertOutputLength(dkLen)
  return blake3(input, { dkLen })
}

export const nobleCrypto: CryptoProvider = {
  async compositeDeriveKeyPair(params) {
    return deriveCompositeKeyPair(params)
  },
  async xwingDeriveKeyPair({ seed }) {
    assertUnsharedBytes(seed)
    return xwing.keygen(seed)
  },
  async xwingEncapsulate({ publicKey, randomness }) {
    assertUnsharedBytes(publicKey)
    assertUnsharedBytes(randomness)
    const { sharedSecret, cipherText } = xwing.encapsulate(publicKey, randomness)
    return { sharedSecret, enc: cipherText }
  },
  async xwingDecapsulate({ secretKey, enc }) {
    assertUnsharedBytes(secretKey)
    assertUnsharedBytes(enc)
    return xwing.decapsulate(enc, secretKey)
  },
  async sign({ alg, privateKey: seed, message }) {
    return sign({ alg, seed, message })
  },
  async signBatch({ alg, items }) {
    if (!signatureAlgorithms.get(alg)?.signs) throw new TypeError('Unsupported signing algorithm')
    return items.map((item) => sign({ alg, seed: item.privateKey, message: item.message }))
  },
  async verify({ alg, signature, message, publicKey }: VerifyItem) {
    return verify({ alg, signature, message, publicKey })
  },
  async verifyBatch(items) {
    return items.map((item) => {
      return verify({
        alg: item.alg,
        signature: item.signature,
        message: item.message,
        publicKey: item.publicKey,
      })
    })
  },
  async blake3({ input, dkLen }) {
    return hash(input, dkLen)
  },
  async blake3Batch({ inputs, dkLen }) {
    assertOutputLength(dkLen)
    return inputs.map((input) => hash(input, dkLen))
  },
}
