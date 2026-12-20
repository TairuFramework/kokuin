import {
  createPrivateKey,
  createPublicKey,
  ECDH,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto'
import type { VerifyItem } from '@kokuin/crypto'
import {
  assertUnsharedBytes,
  type CryptoProvider,
  deriveCompositeKeyPair,
  nobleCrypto,
  type SignatureAlgorithmName,
  signatureAlgorithms,
} from '@kokuin/crypto'

type SignParams = { alg: SignatureAlgorithmName; seed: Uint8Array; message: Uint8Array }

type VerifyOneParams = {
  alg: SignatureAlgorithmName
  signature: Uint8Array
  message: Uint8Array
  publicKey: Uint8Array
}

const PKCS8_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
])
const SPKI_P256_PREFIX = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
])
const P256_HALF_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n >> 1n

async function sign({ alg, seed, message }: SignParams): Promise<Uint8Array> {
  const descriptor = signatureAlgorithms.get(alg)
  if (!descriptor?.signs) throw new TypeError('Unsupported signing algorithm')
  assertUnsharedBytes(seed)
  assertUnsharedBytes(message)
  if (seed.length !== descriptor.privateKeyLength) throw new TypeError('Invalid private key length')
  if (alg === 'ML-DSA-65-Ed25519') return nobleCrypto.sign({ alg, privateKey: seed, message })
  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32)
  der.set(PKCS8_ED25519_PREFIX)
  der.set(seed, PKCS8_ED25519_PREFIX.length)
  try {
    const key = createPrivateKey({ key: Buffer.from(der.buffer), format: 'der', type: 'pkcs8' })
    return new Uint8Array(nodeSign(null, message, key))
  } finally {
    der.fill(0)
  }
}

function bigIntBE(bytes: Uint8Array): bigint {
  let value = 0n
  for (const byte of bytes) value = (value << 8n) | BigInt(byte)
  return value
}

function verifyES256(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  for (const bytes of [signature, message, publicKey]) assertUnsharedBytes(bytes)
  if (signature.length !== 64) return false
  if (
    !(
      (publicKey.length === 33 && (publicKey[0] === 2 || publicKey[0] === 3)) ||
      (publicKey.length === 65 && publicKey[0] === 4)
    )
  )
    return false
  if (bigIntBE(signature.subarray(32)) > P256_HALF_ORDER) return false
  try {
    const point =
      publicKey.length === 33
        ? new Uint8Array(
            ECDH.convertKey(
              publicKey,
              'prime256v1',
              undefined,
              undefined,
              'uncompressed',
            ) as Buffer,
          )
        : publicKey
    const spki = new Uint8Array(SPKI_P256_PREFIX.length + 65)
    spki.set(SPKI_P256_PREFIX)
    spki.set(point, SPKI_P256_PREFIX.length)
    const key = createPublicKey({ key: Buffer.from(spki.buffer), format: 'der', type: 'spki' })
    return nodeVerify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, signature)
  } catch {
    return false
  }
}

function verifyOne({ alg, signature, message, publicKey }: VerifyOneParams): Promise<boolean> {
  try {
    if (!signatureAlgorithms.get(alg)) {
      throw new TypeError('Unsupported verification algorithm')
    }
    if (alg === 'ES256') return Promise.resolve(verifyES256(signature, message, publicKey))
    return nobleCrypto.verify({
      alg,
      signature,
      message,
      publicKey,
    })
  } catch (error) {
    return Promise.reject(error)
  }
}

export const nodeCrypto: CryptoProvider = {
  async compositeDeriveKeyPair(params) {
    return deriveCompositeKeyPair(params)
  },
  async sign({ alg, privateKey: seed, message }) {
    return sign({ alg, seed, message })
  },
  async signBatch({ alg, items }) {
    if (!signatureAlgorithms.get(alg)?.signs) throw new TypeError('Unsupported signing algorithm')
    return Promise.all(
      items.map((item) => sign({ alg, seed: item.privateKey, message: item.message })),
    )
  },
  async verify({ alg, signature, message, publicKey }: VerifyItem) {
    return await verifyOne({
      alg,
      signature,
      message,
      publicKey,
    })
  },
  async verifyBatch(items) {
    return await Promise.all(
      items.map((item) => {
        return verifyOne({
          alg: item.alg,
          signature: item.signature,
          message: item.message,
          publicKey: item.publicKey,
        })
      }),
    )
  },
  blake3({ input, dkLen }) {
    return nobleCrypto.blake3({ input, dkLen })
  },
  blake3Batch({ inputs, dkLen }) {
    return nobleCrypto.blake3Batch({ inputs, dkLen })
  },
}
