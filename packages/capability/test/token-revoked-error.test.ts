import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '@kokuin/controller'
import { type MethodRegistry, stringifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  createCapability,
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  isTokenRevokedError,
  now,
  TokenRevokedError,
} from '../src/index.js'
import { authorityIdentity as createSigningIdentity } from './authority-fixture.js'

async function rejection(run: () => unknown): Promise<unknown> {
  try {
    await run()
  } catch (error) {
    return error
  }
  throw new Error('expected rejection')
}

describe('TokenRevokedError', () => {
  test('verified path: a revoked capability is refused with a branded error', async () => {
    const issuer = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
    const holder = createSigningIdentity({ privateKey: new Uint8Array(32).fill(8) })
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: holder.id,
        act: 'write',
        res: 'doc/1',
        exp: now() + 3600,
        jti: 'grant-1',
      },
    })
    const backend = createMemoryRevocationBackend()
    await backend.add(await createRevocationRecord({ signer: issuer, jti: 'grant-1' }))

    const error = await rejection(() => {
      return createRevocationChecker({ backend })({
        token: capability,
        raw: stringifyToken(capability),
      })
    })
    expect(isTokenRevokedError(error)).toBe(true)
    expect(error).toBeInstanceOf(TokenRevokedError)
    expect((error as Error).message).toBe('Token revoked: grant-1')
    expect((error as Error).name).toBe('TokenRevokedError')
  })

  test('denied-key path: the refusal is branded and carries the resolution failure as cause', async () => {
    const seed = new Uint8Array(32).fill(53)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = inception.event.k[0]
    if (leaked === undefined) throw new Error('expected inception key')
    const rotated: Array<SignedEvent> = [inception, rotate]
    const revoked: Array<SignedEvent> = [
      inception,
      rotate,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: rotate.event,
        snapshot: { members: [], deny: [keyTarget(leaked)] },
      }),
    ]
    const registry = (log: Array<SignedEvent>): MethodRegistry => {
      return [
        createControllerResolver({
          loadLog: async (asked) => (asked === did ? { chain: log, events: [] } : undefined),
        }),
      ]
    }
    const thief = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: revoked, events: [] },
    })
    const holder = createSigningIdentity({ privateKey: new Uint8Array(32).fill(61) })

    const capability = await createCapability({
      signer: owner,
      payload: {
        sub: did,
        aud: holder.id,
        act: 'write',
        res: 'doc/1',
        exp: now() + 3600,
        jti: 'grant-1',
      },
    })
    const backend = createMemoryRevocationBackend({ methods: registry(rotated) })
    await backend.add(await createRevocationRecord({ signer: thief, jti: 'grant-1' }))

    const error = await rejection(() => {
      return createRevocationChecker({ backend, methods: registry(revoked) })({
        token: capability,
        raw: stringifyToken(capability),
      })
    })
    expect(isTokenRevokedError(error)).toBe(true)
    expect((error as Error).message).toBe('Token revoked: grant-1')
    expect((error as Error).cause).toBeDefined()
  })

  test('isTokenRevokedError does not match by message', () => {
    expect(isTokenRevokedError(new Error('Token revoked: x'))).toBe(false)
    expect(isTokenRevokedError('Token revoked: x')).toBe(false)
  })
})
