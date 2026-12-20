import { blake3 } from '@noble/hashes/blake3.js'

export const TEST_BLAKE3_DESCRIPTOR = {
  name: 'X-TEST-BLAKE3',
  multicodec: new Uint8Array([0x80, 0x80, 0xc0, 0x01]),
  privateKeyLength: 32,
  didKeyLength: 48,
  verifyKeyLengths: [48],
  signatureLength: 96,
  security: 'classical' as const,
  maxEncodedKey: 80,
  abiID: 0x7f00,
  signs: false,
}

export type TestBlake3SignParams = { seed: Uint8Array; message: Uint8Array }
export type TestBlake3VerifyParams = {
  publicKey: Uint8Array
  message: Uint8Array
  signature: Uint8Array
}

function signatureFor(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
  const input = new Uint8Array(publicKey.length + message.length)
  input.set(publicKey)
  input.set(message, publicKey.length)
  return blake3(input, { dkLen: TEST_BLAKE3_DESCRIPTOR.signatureLength })
}

export function testBlake3Sign({ seed, message }: TestBlake3SignParams): Uint8Array {
  return signatureFor(blake3(seed, { dkLen: TEST_BLAKE3_DESCRIPTOR.didKeyLength }), message)
}

export function testBlake3Verify({
  publicKey,
  message,
  signature,
}: TestBlake3VerifyParams): boolean {
  if (
    publicKey.length !== TEST_BLAKE3_DESCRIPTOR.didKeyLength ||
    signature.length !== TEST_BLAKE3_DESCRIPTOR.signatureLength
  )
    return false
  const expected = signatureFor(publicKey, message)
  return signature.every((byte, index) => byte === expected[index])
}
