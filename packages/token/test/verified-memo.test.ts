import { compositePublicKey, compositeSign, nobleCrypto } from '@kokuin/crypto'
import type * as ed25519Module from '@noble/curves/ed25519.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import type * as nistModule from '@noble/curves/nist.js'
import { p256 } from '@noble/curves/nist.js'
import { fromUTF } from '@sozai/codec'
import { beforeEach, describe, expect, test, vi } from 'vitest'

import { IssuerKeyNotFoundError } from '../src/did.js'
import { createSigningIdentityForDID, randomIdentity } from '../src/identity.js'
import { verifyToken } from '../src/token.js'
import {
  memoizeVerifier,
  VERIFIED_MEMO_MAX_MESSAGE_BYTES,
  VERIFIED_MEMO_MAX_TOTAL_BYTES,
  VERIFIED_MEMO_SIZE,
  verifiedSignatureMemoSize,
} from '../src/verified-memo.js'
import type { VerifierParams } from '../src/verifier.js'
import { getVerifier } from '../src/verifier.js'

vi.mock('@noble/curves/ed25519.js', async (importOriginal) => {
  const original = await importOriginal<typeof ed25519Module>()
  return {
    ...original,
    ed25519: {
      ...original.ed25519,
      sign: vi.fn(original.ed25519.sign),
      verify: vi.fn(original.ed25519.verify),
    },
  }
})
vi.mock('@noble/curves/nist.js', async (importOriginal) => {
  const original = await importOriginal<typeof nistModule>()
  return { ...original, p256: { ...original.p256, verify: vi.fn(original.p256.verify) } }
})

const ed25519Sign = vi.mocked(ed25519.sign)
const ed25519Verify = vi.mocked(ed25519.verify)
const actual = {
  ed25519: {
    sign: ed25519Sign.getMockImplementation() as typeof ed25519.sign,
    verify: ed25519Verify.getMockImplementation() as typeof ed25519.verify,
  },
}
const p256Verify = vi.mocked(p256.verify)

function signed(message = new TextEncoder().encode('hello')) {
  const privateKey = ed25519.utils.randomSecretKey()
  const publicKey = ed25519.getPublicKey(privateKey)
  const signature = ed25519.sign(message, privateKey)
  return { privateKey, publicKey, signature, message }
}

let memoSize = 0

beforeEach(() => {
  memoSize = verifiedSignatureMemoSize()

  ed25519Sign.mockClear()
  ed25519Verify.mockClear()
  p256Verify.mockClear()
})

describe('memoizeVerifier()', () => {
  test('identical inputs verify once, then hit', () => {
    const underlying = vi.fn(() => true)
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()

    expect(verify({ signature, message, publicKey })).toBe(true)
    expect(
      verify({
        signature: signature.slice(),
        message: message.slice(),
        publicKey: publicKey.slice(),
      }),
    ).toBe(true)
    expect(underlying).toHaveBeenCalledTimes(1)
  })

  test('a different message under the same signature and key is re-verified and rejected', () => {
    const verify = memoizeVerifier('EdDSA', ({ signature, message, publicKey }) =>
      ed25519.verify(signature, message, publicKey),
    )
    const { publicKey, signature, message } = signed()

    expect(verify({ signature, message, publicKey })).toBe(true)
    const tampered = message.slice()
    tampered.set([(tampered[0] ?? 0) ^ 1])
    expect(verify({ signature, message: tampered, publicKey })).toBe(false)
    expect(verify({ signature, message, publicKey })).toBe(true)
  })

  test('a message mutated after it was verified does not hit', () => {
    const underlying = vi.fn(({ signature, message, publicKey }: VerifierParams) =>
      ed25519.verify(signature, message, publicKey),
    )
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()

    expect(verify({ signature, message, publicKey })).toBe(true)
    message.set([(message[0] ?? 0) ^ 1])
    expect(verify({ signature, message, publicKey })).toBe(false)
    expect(underlying).toHaveBeenCalledTimes(2)
  })

  test('the algorithm is part of the key', () => {
    const underlying = vi.fn(() => true)
    const { publicKey, signature, message } = signed()
    memoizeVerifier('EdDSA', underlying)({ signature, message, publicKey })
    memoizeVerifier('ES256', underlying)({ signature, message, publicKey })
    expect(underlying).toHaveBeenCalledTimes(2)
  })

  test('key and signature boundaries are part of the key', () => {
    const underlying = vi.fn(() => true)
    const verify = memoizeVerifier('ES256', underlying)
    const message = new Uint8Array([1])
    verify({
      signature: new Uint8Array([3, 4]),
      message,
      publicKey: new Uint8Array([1, 2]),
    })
    verify({
      signature: new Uint8Array([2, 3, 4]),
      message,
      publicKey: new Uint8Array([1]),
    })
    expect(underlying).toHaveBeenCalledTimes(2)
  })

  test('failures are never cached', () => {
    const underlying = vi.fn(() => false)
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()

    expect(verify({ signature, message, publicKey })).toBe(false)
    expect(verify({ signature, message, publicKey })).toBe(false)
    expect(underlying).toHaveBeenCalledTimes(2)
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 0)
  })

  test('thrown errors are never cached', () => {
    const underlying = vi.fn((): boolean => {
      throw new Error('boom')
    })
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()

    expect(() => verify({ signature, message, publicKey })).toThrow('boom')
    expect(() => verify({ signature, message, publicKey })).toThrow('boom')
    expect(underlying).toHaveBeenCalledTimes(2)
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 0)
  })

  test('async verifiers: only a resolved true is cached', async () => {
    const underlying = vi.fn(async () => true)
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()

    await expect(verify({ signature, message, publicKey })).resolves.toBe(true)
    expect(await verify({ signature, message, publicKey })).toBe(true)
    expect(underlying).toHaveBeenCalledTimes(1)

    const rejecting = vi.fn(async () => {
      throw new Error('nope')
    })
    const failing = memoizeVerifier('ES256', rejecting)
    await expect(failing({ signature, message, publicKey })).rejects.toThrow('nope')
    await expect(failing({ signature, message, publicKey })).rejects.toThrow('nope')
    expect(rejecting).toHaveBeenCalledTimes(2)
  })

  test('only a strict true is cached', () => {
    const underlying = vi.fn(() => 1 as unknown as boolean)
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature, message } = signed()
    verify({ signature, message, publicKey })
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 0)
  })

  test('messages over the size threshold are not cached', () => {
    const underlying = vi.fn(() => true)
    const verify = memoizeVerifier('EdDSA', underlying)
    const { publicKey, signature } = signed()
    const large = new Uint8Array(VERIFIED_MEMO_MAX_MESSAGE_BYTES + 1)

    verify({ signature, message: large, publicKey })
    verify({ signature, message: large, publicKey })
    expect(underlying).toHaveBeenCalledTimes(2)
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 0)

    const atLimit = new Uint8Array(VERIFIED_MEMO_MAX_MESSAGE_BYTES)
    verify({ signature, message: atLimit, publicKey })
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 1)
  })
})

describe('getVerifier()', () => {
  test('default EdDSA verifier is memoized', async () => {
    const verify = getVerifier({ keyPurpose: 'write', algorithm: 'EdDSA' })
    const { publicKey, signature, message } = signed()
    await expect(verify({ signature, message, publicKey })).resolves.toBe(true)
    expect(verify({ signature, message, publicKey })).toBe(true)
    expect(ed25519Verify).toHaveBeenCalledTimes(1)
  })

  test('default ES256 verifier is memoized', async () => {
    const privateKey = p256.utils.randomSecretKey()
    const publicKey = p256.getPublicKey(privateKey)
    const message = new TextEncoder().encode('hello')
    const signature = p256.sign(message, privateKey, { lowS: true })
    const verify = getVerifier({ keyPurpose: 'write', algorithm: 'ES256' })
    await expect(verify({ signature, message, publicKey })).resolves.toBe(true)
    expect(verify({ signature, message, publicKey })).toBe(true)
    expect(p256Verify).toHaveBeenCalledTimes(1)
  })

  test('a caller-supplied verifier bypasses the memo', () => {
    const custom = vi.fn(() => true)
    const verify = getVerifier({
      keyPurpose: 'write',
      algorithm: 'EdDSA',
      verifiers: { EdDSA: custom },
    })
    const { publicKey, signature, message } = signed()
    verify({ signature, message, publicKey })
    verify({ signature, message, publicKey })
    expect(custom).toHaveBeenCalledTimes(2)
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 0)
  })

  test('a memoized default success does not answer for a caller-supplied verifier', async () => {
    const identity = randomIdentity()
    const token = await identity.signToken({ payload: { test: true } })
    await verifyToken({ keyPurpose: 'write', token })
    expect(verifiedSignatureMemoSize()).toBe(memoSize + 1)

    const rejecting = vi.fn(() => false)
    await expect(
      verifyToken({ keyPurpose: 'write', token, verifiers: { EdDSA: rejecting } }),
    ).rejects.toThrow('Invalid signature')
    expect(rejecting).toHaveBeenCalledTimes(1)
  })
})

describe('verifyToken() with the memo', () => {
  test('re-verifying the same serialized token verifies its signature once', async () => {
    const identity = randomIdentity()
    const token = await identity.signToken({ payload: { test: true } })
    const copy = () => JSON.parse(JSON.stringify(token))
    await verifyToken({ keyPurpose: 'write', token: copy() })
    await verifyToken({ keyPurpose: 'write', token: copy() })
    await verifyToken({ keyPurpose: 'write', token: copy() })
    expect(ed25519Verify).toHaveBeenCalledTimes(1)
  })
})

function busy(ms: number): void {
  const end = Date.now() + ms
  while (Date.now() < end) {}
}

describe('cooperative yields', () => {
  test('a run of verifications lets a timer scheduled before it fire', async () => {
    const identity = randomIdentity()
    const tokens = await Promise.all(
      Array.from({ length: 20 }, (_, i) => identity.signToken({ payload: { i } })),
    )
    ed25519Verify.mockImplementation((signature, message, publicKey) => {
      busy(2)
      return actual.ed25519.verify(signature, message, publicKey)
    })
    try {
      let done = 0
      let firedAfter = -1
      setTimeout(() => {
        firedAfter = done
      }, 0)
      for (const token of tokens) {
        await verifyToken({ keyPurpose: 'write', token: JSON.parse(JSON.stringify(token)) })
        done++
      }
      expect(ed25519Verify).toHaveBeenCalledTimes(tokens.length)
      expect(firedAfter).toBeGreaterThanOrEqual(0)
      expect(firedAfter).toBeLessThan(tokens.length)
    } finally {
      ed25519Verify.mockImplementation(actual.ed25519.verify)
    }
  })

  test('a run of signatures lets a timer scheduled before it fire', async () => {
    const identity = randomIdentity()
    ed25519Sign.mockImplementation((message, secretKey) => {
      busy(2)
      return actual.ed25519.sign(message, secretKey)
    })
    try {
      const count = 20
      let done = 0
      let firedAfter = -1
      setTimeout(() => {
        firedAfter = done
      }, 0)
      for (let i = 0; i < count; i++) {
        await identity.signToken({ payload: { i } })
        done++
      }
      expect(ed25519Sign).toHaveBeenCalledTimes(count)
      expect(firedAfter).toBeGreaterThanOrEqual(0)
      expect(firedAfter).toBeLessThan(count)
    } finally {
      ed25519Sign.mockImplementation(actual.ed25519.sign)
    }
  })
})

test('the memo is bounded and evicts the least recently used entry', () => {
  const underlying = vi.fn(() => true)
  const verify = memoizeVerifier('EdDSA', underlying)
  const publicKey = ed25519.getPublicKey(ed25519.utils.randomSecretKey())
  const message = new Uint8Array([7])
  const sig = (i: number) => {
    const s = new Uint8Array(64)
    new DataView(s.buffer).setUint32(0, i)
    return s
  }

  for (let i = 0; i < VERIFIED_MEMO_SIZE; i++) {
    verify({ signature: sig(i), message, publicKey })
  }
  expect(verifiedSignatureMemoSize()).toBe(VERIFIED_MEMO_SIZE)
  verify({ signature: sig(0), message, publicKey })
  expect(underlying).toHaveBeenCalledTimes(VERIFIED_MEMO_SIZE)

  verify({ signature: sig(VERIFIED_MEMO_SIZE), message, publicKey })
  expect(verifiedSignatureMemoSize()).toBe(VERIFIED_MEMO_SIZE)

  underlying.mockClear()
  verify({ signature: sig(0), message, publicKey })
  expect(underlying).toHaveBeenCalledTimes(0)
  verify({ signature: sig(1), message, publicKey })
  expect(underlying).toHaveBeenCalledTimes(1)
})

test('resolves a did:kokuin issuer again for a verified token object', async () => {
  const privateKey = new Uint8Array(64).fill(11)
  const publicKey = compositePublicKey(privateKey)
  const identity = createSigningIdentityForDID({
    id: 'did:kokuin:test',
    privateKey,
    alg: 'ML-DSA-65-Ed25519',
    publicKey,
  })
  let denied = false
  const error = new IssuerKeyNotFoundError({ message: 'Key denied' })
  const methods = [
    {
      method: 'kokuin',
      async resolve() {
        if (denied) throw error
        return { alg: 'ML-DSA-65-Ed25519', publicKey }
      },
    },
  ]
  const verify = vi.fn(nobleCrypto.verify)
  const crypto = { ...nobleCrypto, verify }
  const token = await verifyToken({
    keyPurpose: 'authority',
    token: await identity.signToken({ payload: {} }),
    methods,
    crypto,
  })
  expect(await verifyToken({ keyPurpose: 'authority', token, methods, crypto })).toBe(token)
  denied = true
  await expect(verifyToken({ keyPurpose: 'authority', token, methods, crypto })).rejects.toBe(error)
  expect(verify).toHaveBeenCalledTimes(1)
})

test('a memo entry has a fixed size', () => {
  const privateKey = new Uint8Array(64).fill(12)
  const publicKey = compositePublicKey(privateKey)
  const message = fromUTF('composite memo')
  const signature = compositeSign({ privateKey, message })
  const input = { publicKey, signature, message }
  let allowed = true
  const underlying = () => allowed
  const verify = memoizeVerifier('ML-DSA-65-Ed25519', underlying)
  const largeEntryCount =
    Math.floor(VERIFIED_MEMO_MAX_TOTAL_BYTES / VERIFIED_MEMO_MAX_MESSAGE_BYTES) + 1
  const entry = (index: number) => {
    const message = new Uint8Array(index < largeEntryCount ? VERIFIED_MEMO_MAX_MESSAGE_BYTES : 4)
    new DataView(message.buffer).setUint32(0, index + 1)
    return { ...input, message }
  }
  for (let index = 0; index < VERIFIED_MEMO_SIZE; index++) {
    verify(entry(index))
  }
  expect(verifiedSignatureMemoSize()).toBe(VERIFIED_MEMO_SIZE)
  allowed = false
  for (const index of [0, VERIFIED_MEMO_SIZE / 2, VERIFIED_MEMO_SIZE - 1]) {
    expect(verify(entry(index))).toBe(true)
  }
  allowed = true
  const atLimit = { ...input, message: new Uint8Array(VERIFIED_MEMO_MAX_MESSAGE_BYTES) }
  expect(verify(atLimit)).toBe(true)
  expect(verifiedSignatureMemoSize()).toBe(VERIFIED_MEMO_SIZE)
  allowed = false
  expect(verify(atLimit)).toBe(true)
  expect(verify(entry(0))).toBe(true)
  expect(verify(entry(1))).toBe(false)
  allowed = true
  expect(verify(input)).toBe(true)
  allowed = false
  expect(verify(input)).toBe(true)
  expect(memoizeVerifier('ES256', underlying)(input)).toBe(false)
  expect(memoizeVerifier('ML-DSA-65-Ed25519', () => false)(input)).toBe(false)
  for (const field of ['publicKey', 'signature', 'message'] as const) {
    const changed = { ...input, [field]: new Uint8Array(input[field]) }
    changed[field][0] = (changed[field][0] ?? 0) ^ 1
    expect(verify(changed)).toBe(false)
  }
}, 15_000)

test.each(['payload', 'signature', 'publicKey'] as const)(
  'refuses a verified token whose %s changes while its issuer resolves',
  async (field) => {
    const privateKey = new Uint8Array(64).fill(15)
    const publicKey = compositePublicKey(privateKey)
    const identity = createSigningIdentityForDID({
      id: 'did:kokuin:test',
      alg: 'ML-DSA-65-Ed25519',
      publicKey,
      privateKey,
    })
    let mutate: (() => void) | undefined
    const methods = [
      {
        method: 'kokuin',
        async resolve() {
          mutate?.()
          return { alg: 'ML-DSA-65-Ed25519', publicKey }
        },
      },
    ]
    const token = await verifyToken({
      keyPurpose: 'authority',
      token: await identity.signToken({ payload: { value: 'original' } }),
      methods,
    })
    mutate = () => {
      if (field === 'payload') token.payload.value = 'changed'
      else if (field === 'signature') token.signature = 'changed'
      else token.verifiedPublicKey.fill(0)
    }
    await expect(verifyToken({ keyPurpose: 'authority', token, methods })).rejects.toThrow(
      'Invalid token',
    )
  },
)
