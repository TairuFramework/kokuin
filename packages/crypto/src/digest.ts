import { fromUTF, toB32, toB64U } from '@sozai/codec'

import { nobleCrypto } from './noble.js'
import type { CryptoProvider } from './types.js'

export type DigestParams = {
  input: Uint8Array | string
  crypto?: CryptoProvider
  dkLen?: number
}

export async function blake3Digest({
  input,
  crypto = nobleCrypto,
  dkLen = 32,
}: DigestParams): Promise<Uint8Array> {
  return await crypto.blake3({
    input: typeof input === 'string' ? fromUTF(input) : input,
    dkLen,
  })
}

export async function blake3B64U(params: DigestParams): Promise<string> {
  return toB64U(await blake3Digest(params))
}

export async function blake3B32(params: DigestParams): Promise<string> {
  return toB32(await blake3Digest(params))
}
