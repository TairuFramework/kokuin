import {
  createSigningIdentity,
  decodeSignedToken,
  type SignedPayload,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { type CapabilityPayload, checkCapability, checkDelegationChain } from '../src/index.js'

// A `cap` link is a compact token string. A decoded token object passes `verifyToken`, so a received
// payload carrying one must be refused by the walk itself, as the Rust port does.

const T = 1_800_000_000
const HOUR = 3600
const PERMISSION = { act: 'write', res: 'doc/1' }

function key(byte: number): SigningIdentity {
  return createSigningIdentity({ privateKey: new Uint8Array(32).fill(byte) })
}

async function jwt(signer: SigningIdentity, payload: Record<string, unknown>): Promise<string> {
  return stringifyToken(await signer.signToken({ payload }))
}

/** `token` decoded to an object, as a received JSON payload would carry it. */
function tokenObject(token: string): Record<string, unknown> {
  return JSON.parse(JSON.stringify(decodeSignedToken(token)))
}

const root = key(1)
const a = key(2)
const b = key(3)
const exp = T + HOUR
const rootToA = await jwt(root, { sub: root.id, aud: a.id, act: 'write', res: '*', exp })
const aToB = await jwt(a, { sub: root.id, aud: b.id, act: 'write', res: 'doc/*', exp })

function check(payload: Record<string, unknown>): Promise<void> {
  return checkCapability({ permission: PERMISSION, payload: payload as SignedPayload, atTime: T })
}

describe('a cap link that is not a string', () => {
  test('the same chain as strings is accepted', async () => {
    await expect(check({ iss: a.id, sub: root.id, cap: [rootToA] })).resolves.toBeUndefined()
    await expect(check({ iss: b.id, sub: root.id, cap: [aToB, rootToA] })).resolves.toBeUndefined()
  })

  test('a token object as the only link is refused', async () => {
    await expect(check({ iss: a.id, sub: root.id, cap: [tokenObject(rootToA)] })).rejects.toThrow(
      'Unsupported token',
    )
  })

  test('a token object as the whole cap claim is refused', async () => {
    await expect(check({ iss: a.id, sub: root.id, cap: tokenObject(rootToA) })).rejects.toThrow(
      'Unsupported token',
    )
  })

  test('a token object after a valid link is refused', async () => {
    await expect(
      check({ iss: b.id, sub: root.id, cap: [aToB, tokenObject(rootToA)] }),
    ).rejects.toThrow('Unsupported token')
  })

  test('a presented capability with a token object as its parent is refused', async () => {
    const presented = { ...decodeSignedToken(aToB).payload, cap: [tokenObject(rootToA)] }
    await expect(check(presented)).rejects.toThrow('Unsupported token')
  })

  test('checkDelegationChain refuses a token object link', async () => {
    const payload = decodeSignedToken<CapabilityPayload>(aToB).payload
    // Untyped, as a received chain is.
    const capabilities: Array<string> = JSON.parse(JSON.stringify([tokenObject(rootToA)]))
    await expect(checkDelegationChain({ payload, capabilities, atTime: T })).rejects.toThrow(
      'Unsupported token',
    )
  })

  test('checkDelegationChain refuses a token object after a valid link', async () => {
    const payload = { iss: b.id, sub: root.id, aud: a.id, act: 'write', res: 'doc/1', exp }
    const capabilities: Array<string> = JSON.parse(JSON.stringify([aToB, tokenObject(rootToA)]))
    await expect(checkDelegationChain({ payload, capabilities, atTime: T })).rejects.toThrow(
      'Unsupported token',
    )
  })
})
