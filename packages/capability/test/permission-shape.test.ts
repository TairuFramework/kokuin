import {
  createSigningIdentity,
  decodeSignedToken,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  type CapabilityPayload,
  checkCapability,
  checkDelegationChain,
  hasPermission,
  type Permission,
} from '../src/index.js'

// A grant or request that is not a string or an array of strings matches nothing. A missing `act`
// read as `undefined` matched a `*` grant, and a non-string entry matched one too.

const T = 1_800_000_000
const HOUR = 3600
const PERMISSION: Permission = { act: 'write', res: 'doc/1' }
const ANY: Permission = { act: '*', res: '*' }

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

const MALFORMED: Array<[string, Record<string, unknown>]> = [
  ['no act or res', {}],
  ['a number act', { act: 5, res: '*' }],
  ['a non-string act entry', { act: ['*', 5], res: '*' }],
  ['a number res', { act: '*', res: 5 }],
]

describe('a malformed permission matches nothing', () => {
  for (const [label, shape] of MALFORMED) {
    test(`hasPermission: a grant with ${label}`, async () => {
      const granted = await payloadOf({ signer: key(1), claims: shape })
      expect(hasPermission({ expected: PERMISSION, granted })).toBe(false)
    })

    test(`hasPermission: a request with ${label}`, async () => {
      const expected = await payloadOf({ signer: key(1), claims: shape })
      expect(hasPermission({ expected, granted: ANY })).toBe(false)
    })

    for (const parent of [ANY, PERMISSION]) {
      test(`checkDelegationChain: a payload with ${label} under ${parent.act}/${parent.res}`, async () => {
        const root = key(1)
        const holder = key(2)
        const link = await jwt(root, { sub: root.id, aud: holder.id, ...parent, exp: T + HOUR })
        const payload = await payloadOf({
          signer: holder,
          claims: { sub: root.id, aud: key(3).id, exp: T + 60, ...shape },
        })
        await expect(
          checkDelegationChain({ payload, capabilities: [link], atTime: T }),
        ).rejects.toThrow('Invalid capability: permission mismatch')
      })
    }
  }

  for (const [label, act] of [
    ['a non-string act entry', ['*', 5]],
    ['a number act', 5],
  ] as const) {
    test(`checkCapability: a self-issued payload with ${label}`, async () => {
      const root = key(1)
      const payload = await payloadOf({
        signer: root,
        claims: { sub: root.id, aud: key(2).id, act, res: '*' },
      })
      await expect(checkCapability({ permission: PERMISSION, payload, atTime: T })).rejects.toThrow(
        'Invalid capability: permission not granted',
      )
    })
  }
})
