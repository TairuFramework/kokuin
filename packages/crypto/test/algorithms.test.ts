import { readFileSync } from 'node:fs'
import {
  TEST_BLAKE3_DESCRIPTOR,
  testBlake3Sign,
  testBlake3Verify,
  writeGoldenJSON,
} from '@kokuin/test-utils'
import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { blake3 } from '@noble/hashes/blake3.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { expect, test } from 'vitest'

import {
  AGREEMENT_ALGORITHM_DESCRIPTORS,
  agreementAlgorithms,
  createAgreementAlgorithms,
  createSignatureAlgorithms,
  nobleCrypto,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  signatureAlgorithms,
} from '../src/index.js'

const seed = new Uint8Array(32).fill(7)
const message = new Uint8Array([1, 2, 3])

test('matches every field and row order in the golden algorithm file', () => {
  const path = new URL('./golden/algorithms.json', import.meta.url)
  const actual = {
    signature: SIGNATURE_ALGORITHM_DESCRIPTORS.map((descriptor) => ({
      jose: descriptor.name,
      multicodec: bytesToHex(descriptor.multicodec),
      private_key_length: descriptor.privateKeyLength,
      did_key_length: descriptor.didKeyLength,
      verify_key_lengths: descriptor.verifyKeyLengths,
      signature_length: descriptor.signatureLength,
      max_encoded_key: descriptor.maxEncodedKey,
      abi_id: descriptor.abiID,
    })),
    agreement: AGREEMENT_ALGORITHM_DESCRIPTORS.map((descriptor) => ({
      name: descriptor.name,
      multicodec: bytesToHex(descriptor.multicodec),
      public_key_length: descriptor.publicKeyLength,
      max_encoded_key: descriptor.maxEncodedKey,
    })),
  }
  if (process.env.UPDATE_GOLDEN === '1') {
    writeGoldenJSON(path, actual)
  }
  const golden: unknown = JSON.parse(readFileSync(path, 'utf8'))
  expect(actual).toEqual(golden)
  expect(SIGNATURE_ALGORITHM_DESCRIPTORS.map(({ signs }) => signs)).toEqual([false, true, true])
  expect(signatureAlgorithms.maxEncodedKey).toBe(2716)
  expect(agreementAlgorithms.maxEncodedKey).toBe(1668)
  expect(agreementAlgorithms.get('X-Wing')).toEqual(AGREEMENT_ALGORITHM_DESCRIPTORS[0])
  expect(agreementAlgorithms.get('unknown')).toBeUndefined()
})

test('registers a test descriptor without enabling it in the shipped table', () => {
  expect(TEST_BLAKE3_DESCRIPTOR).toEqual({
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
  })
  const descriptors = [...SIGNATURE_ALGORITHM_DESCRIPTORS, TEST_BLAKE3_DESCRIPTOR]
  const table = createSignatureAlgorithms(descriptors)
  const publicKey = new Uint8Array(48).fill(9)
  expect(table.get('X-TEST-BLAKE3')).toEqual(TEST_BLAKE3_DESCRIPTOR)
  expect(table.descriptors).toEqual(descriptors)
  expect(
    table.splitMulticodec(new Uint8Array([...TEST_BLAKE3_DESCRIPTOR.multicodec, ...publicKey])),
  ).toEqual({ descriptor: TEST_BLAKE3_DESCRIPTOR, publicKey })
  expect(table.maxEncodedKey).toBe(signatureAlgorithms.maxEncodedKey)
  expect(signatureAlgorithms.get('X-TEST-BLAKE3')).toBeUndefined()
  expect(table.splitMulticodec(new Uint8Array([0xff]))).toBeNull()
  expect(table.splitMulticodec(new Uint8Array([0x80]))).toBeNull()
  expect(createSignatureAlgorithms([]).maxEncodedKey).toBe(0)
  expect(createAgreementAlgorithms([]).maxEncodedKey).toBe(0)
})

test('refuses duplicate names and equal or overlapping codecs in either order', () => {
  expect(() => createSignatureAlgorithms([TEST_BLAKE3_DESCRIPTOR, TEST_BLAKE3_DESCRIPTOR])).toThrow(
    'Duplicate algorithm name',
  )
  for (const multicodec of [
    new Uint8Array([0xed]),
    new Uint8Array([0xed, 0x01]),
    new Uint8Array([0xed, 0x01, 0x00]),
  ]) {
    const extra = { ...TEST_BLAKE3_DESCRIPTOR, multicodec }
    expect(() => createSignatureAlgorithms([...SIGNATURE_ALGORITHM_DESCRIPTORS, extra])).toThrow(
      'Overlapping multicodec prefix',
    )
    expect(() => createSignatureAlgorithms([extra, ...SIGNATURE_ALGORITHM_DESCRIPTORS])).toThrow(
      'Overlapping multicodec prefix',
    )
  }
  const agreement = {
    name: 'test',
    multicodec: new Uint8Array([0x81, 0x80, 0xc0, 0x01, 0x00]),
    publicKeyLength: 48,
    security: 'classical' as const,
    maxEncodedKey: 80,
  }
  expect(() => createAgreementAlgorithms([...AGREEMENT_ALGORITHM_DESCRIPTORS, agreement])).toThrow(
    'Overlapping multicodec prefix',
  )
  expect(() => createAgreementAlgorithms([agreement, ...AGREEMENT_ALGORITHM_DESCRIPTORS])).toThrow(
    'Overlapping multicodec prefix',
  )
  expect(() => createAgreementAlgorithms([agreement, agreement])).toThrow(
    'Duplicate algorithm name',
  )
  const table = createAgreementAlgorithms([agreement])
  expect(table.get('test')).toEqual(agreement)
  expect(table.descriptors).toEqual([agreement])
  expect(table.maxEncodedKey).toBe(80)
})

test('rejects unlisted lengths and accepts an uncompressed P-256 public key', async () => {
  const publicKey = ed25519.getPublicKey(seed)
  const signature = ed25519.sign(message, seed)
  expect(await nobleCrypto.verify({ alg: 'EdDSA', signature, message, publicKey })).toBe(true)
  for (const length of [63, 65, 96]) {
    const invalid = new Uint8Array(length)
    invalid.set(signature.subarray(0, length))
    expect(await nobleCrypto.verify({ alg: 'EdDSA', signature: invalid, message, publicKey })).toBe(
      false,
    )
  }
  for (const length of [31, 33, 65]) {
    expect(
      await nobleCrypto.verify({
        alg: 'EdDSA',
        signature,
        message,
        publicKey: new Uint8Array(length),
      }),
    ).toBe(false)
  }
  const p256Signature = p256.sign(message, seed)
  expect(
    await nobleCrypto.verify({
      alg: 'ES256',
      signature: p256Signature,
      message,
      publicKey: p256.getPublicKey(seed, false),
    }),
  ).toBe(true)
})

test('refuses algorithms outside the shipped table and verification-only signing', async () => {
  const provider = nobleCrypto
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
    await expect(provider.sign({ alg, privateKey: seed, message })).rejects.toThrow(
      new TypeError('Unsupported signing algorithm'),
    )
    await expect(provider.signBatch({ alg, items: [] })).rejects.toThrow(
      new TypeError('Unsupported signing algorithm'),
    )
  }
})

test('test signatures follow the Rust BLAKE3 construction and detect tampering', () => {
  const publicKey = blake3(seed, { dkLen: 48 })
  const signature = testBlake3Sign({ seed, message })
  expect(signature).toEqual(blake3(new Uint8Array([...publicKey, ...message]), { dkLen: 96 }))
  expect(testBlake3Sign({ seed, message })).toEqual(signature)
  expect(testBlake3Verify({ publicKey, message, signature })).toBe(true)
  expect(testBlake3Verify({ publicKey, message: new Uint8Array([1, 2, 4]), signature })).toBe(false)
  expect(testBlake3Verify({ publicKey, message, signature: signature.subarray(0, 95) })).toBe(false)
  expect(testBlake3Verify({ publicKey: new Uint8Array(48), message, signature })).toBe(false)
})

test('freezes shipped descriptor objects and arrays', () => {
  for (const descriptors of [SIGNATURE_ALGORITHM_DESCRIPTORS, AGREEMENT_ALGORITHM_DESCRIPTORS]) {
    expect(Object.isFrozen(descriptors)).toBe(true)
    for (const descriptor of descriptors) expect(Object.isFrozen(descriptor)).toBe(true)
  }
  expect(Object.isFrozen(signatureAlgorithms.descriptors)).toBe(true)
  expect(Object.isFrozen(agreementAlgorithms.descriptors)).toBe(true)
  for (const descriptor of SIGNATURE_ALGORITHM_DESCRIPTORS) {
    expect(Object.isFrozen(descriptor.verifyKeyLengths)).toBe(true)
  }
})

test('X-Wing descriptor encodes and decodes a 1216-byte key', () => {
  const publicKey = xwing.keygen(new Uint8Array(32)).publicKey
  const descriptor = agreementAlgorithms.get('X-Wing')
  expect(descriptor).toEqual({
    name: 'X-Wing',
    multicodec: new Uint8Array([0x81, 0x80, 0xc0, 0x01]),
    publicKeyLength: 1216,
    security: 'hybrid',
    maxEncodedKey: 1668,
  })
  if (descriptor == null) throw new Error('missing X-Wing descriptor')
  const encoded = new Uint8Array([...descriptor.multicodec, ...publicKey])
  const decoded = agreementAlgorithms.splitMulticodec(encoded)
  expect(decoded?.descriptor.name).toBe('X-Wing')
  expect(decoded?.publicKey).toEqual(publicKey)
  expect(descriptor.maxEncodedKey).toBe(Math.ceil((1220 * Math.log(256)) / Math.log(58)) + 1)
})

test('rejects a 1215-byte X-Wing key', () => {
  const prefix = [0x81, 0x80, 0xc0, 0x01]
  for (const length of [1215, 1217]) {
    expect(
      agreementAlgorithms.splitMulticodec(new Uint8Array([...prefix, ...new Uint8Array(length)])),
    ).toBeNull()
  }
  expect(agreementAlgorithms.splitMulticodec(new Uint8Array([0x81, 0x80]))).toBeNull()
  expect(agreementAlgorithms.splitMulticodec(new Uint8Array([0xff]))).toBeNull()
})

test('ships only the hybrid agreement descriptor', () => {
  expect(AGREEMENT_ALGORITHM_DESCRIPTORS.map(({ name }) => name)).toEqual(['X-Wing'])
  expect(
    agreementAlgorithms.splitMulticodec(new Uint8Array([0xec, 0x01, ...new Uint8Array(32)])),
  ).toBeNull()
})

test('composite descriptor has a prefix distinct from all signature and agreement prefixes', () => {
  const composite = signatureAlgorithms.get('ML-DSA-65-Ed25519')
  expect(composite).toBeDefined()
  if (!composite) throw new Error('missing composite descriptor')
  expect(composite.privateKeyLength).toBe(64)
  for (const other of [...SIGNATURE_ALGORITHM_DESCRIPTORS, ...AGREEMENT_ALGORITHM_DESCRIPTORS]) {
    if (other === composite) continue
    expect(composite.multicodec.subarray(0, other.multicodec.length)).not.toEqual(other.multicodec)
    expect(other.multicodec.subarray(0, composite.multicodec.length)).not.toEqual(
      composite.multicodec,
    )
  }
})
