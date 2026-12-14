import type { SignatureAlgorithmName } from './algorithms.js'
import type { CompositeDeriveKeyPairParams, CompositeKeyPair } from './composite.js'

export type CryptoAlgorithm = 'EdDSA' | 'ES256' | 'ML-DSA-65-Ed25519'
export type SignItem = { privateKey: Uint8Array; message: Uint8Array }
export type VerifyItem = {
  alg: SignatureAlgorithmName
  signature: Uint8Array
  message: Uint8Array
  publicKey: Uint8Array
}

export type CryptoProviderSignParams = {
  alg: SignatureAlgorithmName
  privateKey: Uint8Array
  message: Uint8Array
}
export type CryptoProviderSignBatchParams = { alg: SignatureAlgorithmName; items: Array<SignItem> }
export type CryptoProviderBlake3Params = { input: Uint8Array; dkLen: number }
export type CryptoProviderBlake3BatchParams = { inputs: Array<Uint8Array>; dkLen: number }

export type CryptoProviderXWingDeriveKeyPairParams = { seed: Uint8Array }
export type CryptoProviderXWingDeriveKeyPairResult = {
  secretKey: Uint8Array
  publicKey: Uint8Array
}
export type CryptoProviderXWingEncapsulateParams = {
  publicKey: Uint8Array
  randomness: Uint8Array
}
export type CryptoProviderXWingEncapsulateResult = {
  sharedSecret: Uint8Array
  enc: Uint8Array
}
export type CryptoProviderXWingDecapsulateParams = {
  secretKey: Uint8Array
  enc: Uint8Array
}

export type CryptoProvider = {
  compositeDeriveKeyPair?(params: CompositeDeriveKeyPairParams): Promise<CompositeKeyPair>
  xwingDeriveKeyPair?(
    params: CryptoProviderXWingDeriveKeyPairParams,
  ): Promise<CryptoProviderXWingDeriveKeyPairResult>
  xwingEncapsulate?(
    params: CryptoProviderXWingEncapsulateParams,
  ): Promise<CryptoProviderXWingEncapsulateResult>
  xwingDecapsulate?(params: CryptoProviderXWingDecapsulateParams): Promise<Uint8Array>
  sign(params: CryptoProviderSignParams): Promise<Uint8Array>
  signBatch(params: CryptoProviderSignBatchParams): Promise<Array<Uint8Array>>
  verify(params: VerifyItem): Promise<boolean>
  verifyBatch(items: Array<VerifyItem>): Promise<Array<boolean>>
  blake3(params: CryptoProviderBlake3Params): Promise<Uint8Array>
  blake3Batch(params: CryptoProviderBlake3BatchParams): Promise<Array<Uint8Array>>
}
