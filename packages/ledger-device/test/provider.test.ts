import type { CryptoProvider } from '@kokuin/crypto'
import { isSigningIdentity, verifyToken } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test, vi } from 'vitest'

import { CLA, encodeDerivationPath, INS } from '../src/apdu.js'
import { createLedgerIdentityProvider } from '../src/provider.js'
import type { LedgerTransport } from '../src/types.js'

const TEST_PRIVATE_KEY = ed25519.utils.randomSecretKey()
const TEST_PUBLIC_KEY = ed25519.getPublicKey(TEST_PRIVATE_KEY)

function createMockTransport(): LedgerTransport {
  let messageBuffer = new Uint8Array(0)

  return {
    async send(cla: number, ins: number, p1: number, _p2: number, data?: Uint8Array) {
      if (cla !== CLA) throw new Error(`Unknown CLA: ${cla}`)

      switch (ins) {
        case INS.GET_PUBLIC_KEY:
          return TEST_PUBLIC_KEY

        case INS.SIGN_MESSAGE: {
          if (p1 === 0x00) {
            const pathLen = 1 + (data?.[0] ?? 0) * 4
            messageBuffer = data?.slice(pathLen) ?? new Uint8Array(0)
          } else {
            const combined = new Uint8Array(messageBuffer.length + (data?.length ?? 0))
            combined.set(messageBuffer)
            if (data != null) combined.set(data, messageBuffer.length)
            messageBuffer = combined
          }
          return ed25519.sign(messageBuffer, TEST_PRIVATE_KEY)
        }

        default:
          throw new Error(`Unknown INS: ${ins}`)
      }
    },
  }
}

describe('createLedgerIdentityProvider()', () => {
  test('provideIdentity() returns SigningIdentity', async () => {
    const provider = createLedgerIdentityProvider({ transport: createMockTransport() })
    const identity = await provider.provideIdentity('0')
    expect(identity.id).toMatch(/^did:key:z/)
    expect(isSigningIdentity(identity)).toBe(true)
  })

  test('same keyID returns same DID', async () => {
    const provider = createLedgerIdentityProvider({ transport: createMockTransport() })
    const a = await provider.provideIdentity('0')
    const b = await provider.provideIdentity('0')
    expect(a.id).toBe(b.id)
  })

  test('signToken() rejects an oversized message before sending signing APDUs', async () => {
    const transport = createMockTransport()
    const identity = await createLedgerIdentityProvider({ transport }).provideIdentity('0')
    const send = vi.spyOn(transport, 'send')
    await expect(identity.signToken({ payload: { data: 'x'.repeat(8193) } })).rejects.toThrow(
      /8192/,
    )
    expect(send).not.toHaveBeenCalled()
  })

  test('signToken() produces verifiable JWT', async () => {
    const provider = createLedgerIdentityProvider({ transport: createMockTransport() })
    const identity = await provider.provideIdentity('0')
    const token = await identity.signToken({ payload: { data: 'test' } })
    expect(token.payload.iss).toBe(identity.id)
    const verified = await verifyToken({
      payloadType: 'mutation',
      token: `${token.data}.${token.signature}`,
    })
    expect(verified.payload.data).toBe('test')
  })

  test('exportAgreementSeed sends the agreementPath and returns 32 bytes', async () => {
    const seed = new Uint8Array(32).fill(17)
    const send = vi.fn(async () => seed)
    const provider = createLedgerIdentityProvider({ transport: { send }, basePath: "99'" })
    expect(await provider.exportAgreementSeed({ profile: 3, gen: 1, seq: 7 })).toEqual(seed)
    expect(send).toHaveBeenCalledExactlyOnceWith(
      CLA,
      0x05,
      0,
      0,
      encodeDerivationPath("m/44'/876'/0'/3'/1'/1'/7'"),
    )
  })

  test('rejects a path that is not an agreementPath', async () => {
    const send = vi.fn(async () => new Uint8Array(32))
    const provider = createLedgerIdentityProvider({ transport: { send } })
    for (const value of [-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 0x80000000]) {
      for (const field of ['profile', 'gen', 'seq']) {
        await expect(
          provider.exportAgreementSeed({ profile: 0, gen: 0, seq: 0, [field]: value }),
        ).rejects.toThrow()
      }
    }
    expect(send).not.toHaveBeenCalled()
  })

  test.each([0, 31, 33, 64])('rejects a %i-byte agreement seed response', async (length) => {
    const provider = createLedgerIdentityProvider({
      transport: { send: async () => new Uint8Array(length) },
    })
    await expect(provider.exportAgreementSeed({ profile: 0, gen: 0, seq: 0 })).rejects.toThrow(
      /32 bytes/,
    )
  })

  test('signToken() throws LedgerUserRejectedError on user rejection', async () => {
    const { LedgerUserRejectedError } = await import('../src/errors.js')
    const rejectTransport: LedgerTransport = {
      async send(_cla, ins, _p1, _p2, _data) {
        if (ins === INS.GET_PUBLIC_KEY) return TEST_PUBLIC_KEY
        if (ins === INS.SIGN_MESSAGE) {
          throw new LedgerUserRejectedError()
        }
        throw new Error(`Unexpected INS: ${ins}`)
      },
    }
    const provider = createLedgerIdentityProvider({ transport: rejectTransport })
    const identity = await provider.provideIdentity('0')
    await expect(identity.signToken({ payload: { data: 'test' } })).rejects.toThrow(
      LedgerUserRejectedError,
    )
  })
})

const providerSigning = vi.hoisted(() => ({ sign: vi.fn(), signBatch: vi.fn() }))
vi.mock('@kokuin/crypto', async (importOriginal) => {
  const actual = await importOriginal<{ nobleCrypto: CryptoProvider }>()
  return { ...actual, nobleCrypto: { ...actual.nobleCrypto, ...providerSigning } }
})

test('Ledger APDU signs without provider signing', async () => {
  const transport = createMockTransport()
  const send = vi.spyOn(transport, 'send')
  const identity = await createLedgerIdentityProvider({ transport }).provideIdentity('0')
  await verifyToken({
    payloadType: 'mutation',
    token: await identity.signToken({ payload: { sub: 'retained' } }),
  })
  expect(send.mock.calls.some((call) => call[1] === INS.SIGN_MESSAGE)).toBe(true)
  expect(providerSigning.sign).not.toHaveBeenCalled()
  expect(providerSigning.signBatch).not.toHaveBeenCalled()
})
