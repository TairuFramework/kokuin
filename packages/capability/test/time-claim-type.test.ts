import {
  createSigningIdentity,
  decodeSignedToken,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  assertNonExpired,
  assertValidIssuedAt,
  assertValidNotBefore,
  type CapabilityPayload,
  checkCapability,
  checkDelegationChain,
} from '../src/index.js'

// A present time claim that is not a finite number is refused, never coerced: `"abc"` reads as
// NaN, which no comparison holds for, so it never expired.

const T = 1_800_000_000
const HOUR = 3600
const PERMISSION = { act: 'write', res: 'doc/1' }

const NOT_NUMBERS: Array<[string, unknown]> = [
  ['a numeric string', '100'],
  ['an empty string', ''],
  ['a one-element array', [100]],
  ['a non-numeric string', 'abc'],
  ['NaN', Number.NaN],
  ['Infinity', Number.POSITIVE_INFINITY],
  ['-Infinity', Number.NEGATIVE_INFINITY],
  ['a boolean', true],
  ['an object', {}],
]

function key(byte: number): SigningIdentity {
  return createSigningIdentity({ privateKey: new Uint8Array(32).fill(byte) })
}

async function jwt(signer: SigningIdentity, payload: Record<string, unknown>): Promise<string> {
  return stringifyToken(await signer.signToken({ payload }))
}

/** `claims` as signed by `signer`, untyped as a received payload is. */
async function payloadOf(params: {
  signer: SigningIdentity
  claims: Record<string, unknown>
}): Promise<CapabilityPayload> {
  return decodeSignedToken<CapabilityPayload>(await jwt(params.signer, params.claims)).payload
}

const NULL_CLAIM: unknown = null

type Claims = { exp?: number; iat?: number; nbf?: number }

const assertions = [
  ['exp', (payload: Claims) => assertNonExpired({ payload, atTime: T })],
  ['iat', (payload: Claims) => assertValidIssuedAt({ payload, atTime: T })],
  ['nbf', (payload: Claims) => assertValidNotBefore({ payload, atTime: T })],
] as const

describe('time claims must be finite numbers', () => {
  for (const [claim, assert] of assertions) {
    for (const [label, value] of NOT_NUMBERS) {
      test(`${claim}: ${label} is refused`, () => {
        expect(() => assert({ [claim]: value } as Claims)).toThrow(
          `Invalid token: ${claim} must be a finite number`,
        )
      })
    }
    test(`${claim}: absent or null is no claim`, () => {
      expect(() => assert({})).not.toThrow()
      expect(() => assert({ [claim]: NULL_CLAIM } as Claims)).not.toThrow()
    })
  }

  test('a self-issued payload with a string exp is refused', async () => {
    const root = key(1)
    const payload = await payloadOf({
      signer: root,
      claims: { sub: root.id, aud: key(2).id, ...PERMISSION, exp: '100' },
    })
    await expect(checkCapability({ permission: PERMISSION, payload, atTime: T })).rejects.toThrow(
      'Invalid token: exp must be a finite number',
    )
  })

  test('a presented grant with a string nbf is refused', async () => {
    const root = key(1)
    const holder = key(2)
    const link = await jwt(root, { sub: root.id, aud: holder.id, ...PERMISSION, exp: T + HOUR })
    const payload = await payloadOf({
      signer: holder,
      claims: {
        sub: root.id,
        aud: key(3).id,
        ...PERMISSION,
        exp: T + 60,
        nbf: '9999999999',
        cap: [link],
      },
    })
    await expect(checkCapability({ permission: PERMISSION, payload, atTime: T })).rejects.toThrow(
      'Invalid token: nbf must be a finite number',
    )
  })

  test('a child exp that is a string is refused under a parent exp', async () => {
    const root = key(1)
    const holder = key(2)
    const link = await jwt(root, { sub: root.id, aud: holder.id, ...PERMISSION, exp: T + HOUR })
    const payload = await payloadOf({
      signer: holder,
      claims: { sub: root.id, aud: key(3).id, ...PERMISSION, exp: '300' },
    })
    await expect(
      checkDelegationChain({ payload, capabilities: [link], atTime: T }),
    ).rejects.toThrow('Invalid token: exp must be a finite number')
  })
})
