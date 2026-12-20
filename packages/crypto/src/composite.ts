import { ed25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256, sha512 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@noble/hashes/utils.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'

import { assertUnsharedBytes } from './bytes.js'
import { strictEd25519Verify } from './ed25519.js'

export const COMPOSITE_PRIVATE_KEY_LENGTH = 64
export const COMPOSITE_PUBLIC_KEY_LENGTH = 1984
export const COMPOSITE_SIGNATURE_LENGTH = 3373

export type CompositeKeyPair = { privateKey: Uint8Array; publicKey: Uint8Array }
export type CompositeDeriveKeyPairParams = { seed: Uint8Array }

export function deriveCompositeKeyPair({ seed }: CompositeDeriveKeyPairParams): CompositeKeyPair {
  assertUnsharedBytes(seed)
  if (seed.length !== 32) throw new TypeError('Expected a 32-byte composite seed')
  const privateKey = hkdf(
    sha256,
    seed,
    new Uint8Array(),
    new TextEncoder().encode('kokuin/composite/v1|ML-DSA-65-Ed25519'),
    64,
  )
  return { privateKey, publicKey: compositePublicKey(privateKey) }
}

export type CompositeSignParams = { privateKey: Uint8Array; message: Uint8Array }
export type CompositeVerifyParams = {
  publicKey: Uint8Array
  message: Uint8Array
  signature: Uint8Array
}

const LABEL = new TextEncoder().encode('COMPSIG-MLDSA65-Ed25519-SHA512')
const PREFIX = new TextEncoder().encode('CompositeAlgorithmSignatures2025')

function representative(message: Uint8Array): Uint8Array {
  return concatBytes(PREFIX, LABEL, new Uint8Array([0]), sha512(message))
}

function assertPrivateKey(privateKey: Uint8Array): void {
  assertUnsharedBytes(privateKey)
  if (privateKey.length !== COMPOSITE_PRIVATE_KEY_LENGTH)
    throw new TypeError('Expected a 64-byte composite seed')
}

export function compositePublicKey(privateKey: Uint8Array): Uint8Array {
  assertPrivateKey(privateKey)
  const keys = ml_dsa65.keygen(privateKey.subarray(0, 32))
  try {
    return concatBytes(keys.publicKey, ed25519.getPublicKey(privateKey.subarray(32)))
  } finally {
    keys.secretKey.fill(0)
  }
}

export function compositeSign({ privateKey, message }: CompositeSignParams): Uint8Array {
  assertPrivateKey(privateKey)
  assertUnsharedBytes(message)
  const keys = ml_dsa65.keygen(privateKey.subarray(0, 32))
  try {
    const input = representative(message)
    return concatBytes(
      ml_dsa65.sign(input, keys.secretKey, { context: LABEL, extraEntropy: false }),
      ed25519.sign(input, privateKey.subarray(32)),
    )
  } finally {
    keys.secretKey.fill(0)
  }
}

export function compositeVerify({ publicKey, message, signature }: CompositeVerifyParams): boolean {
  for (const bytes of [publicKey, message, signature]) assertUnsharedBytes(bytes)
  if (
    publicKey.length !== COMPOSITE_PUBLIC_KEY_LENGTH ||
    signature.length !== COMPOSITE_SIGNATURE_LENGTH
  )
    return false
  try {
    const input = representative(message)
    return (
      strictEd25519Verify({
        signature: signature.subarray(3309),
        message: input,
        publicKey: publicKey.subarray(1952),
      }) &&
      ml_dsa65.verify(signature.subarray(0, 3309), input, publicKey.subarray(0, 1952), {
        context: LABEL,
      })
    )
  } catch {
    return false
  }
}
