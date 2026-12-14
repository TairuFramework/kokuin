import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '@kokuin/controller'
import {
  type MethodRegistry,
  type SigningIdentity,
  stringifyToken,
  verifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  checkCapability,
  createCapability,
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  now,
} from '../src/index.js'
import { authorityIdentity as createSigningIdentity } from './authority-fixture.js'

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

function registry(log: Array<SignedEvent>): MethodRegistry {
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
  log: { chain: rotated, events: [] },
})

const holder = createSigningIdentity({ privateKey: new Uint8Array(32).fill(61) })

async function mint(signer: SigningIdentity, audience: string): Promise<string> {
  return stringifyToken(
    await createCapability({
      signer,
      payload: {
        sub: did,
        aud: audience,
        act: 'write',
        res: 'doc/1',
        exp: now() + 3600,
      },
    }),
  )
}

async function outcome(run: () => Promise<unknown>): Promise<string> {
  try {
    await run()
    return 'ACCEPTED'
  } catch (err) {
    return (err as Error).message
  }
}

describe('a key the profile has revoked', () => {
  test('ROW 1 — verifyToken, head-only: refused, and refused as "not current"', async () => {
    const token = await mint(thief, holder.id)
    const before = await outcome(() =>
      verifyToken({ payloadType: 'controller', token, methods: registry(rotated) }),
    )
    const after = await outcome(() =>
      verifyToken({ payloadType: 'controller', token, methods: registry(revoked) }),
    )
    expect(before).toMatch(/not current/)
    expect(after).toMatch(/not current/)
  })

  test('ROW 2 — verifyToken, historic: refused, where the rotate alone accepted', async () => {
    const token = await mint(thief, holder.id)
    const before = await outcome(() => {
      return verifyToken({
        payloadType: 'controller',
        token,
        methods: registry(rotated),
        historic: true,
      })
    })
    const after = await outcome(() => {
      return verifyToken({
        payloadType: 'controller',
        token,
        methods: registry(revoked),
        historic: true,
      })
    })
    expect(before).toBe('ACCEPTED')
    expect(after).toMatch(/has revoked/)
  })

  test('ROW 3 — checkCapability: the chain link signed by it is refused', async () => {
    const stolen = await mint(thief, holder.id)
    const honest = await mint(owner, holder.id)
    const invoke = (cap: string) => {
      return checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: { iss: holder.id, sub: did, cap: [cap] } as never,
        methods: registry(revoked),
      })
    }
    const denied = await outcome(() => invoke(stolen))
    const control = await outcome(() => invoke(honest))
    expect(denied).toMatch(/has revoked/)
    expect(control).toBe('ACCEPTED')
  })

  test('a revocation record the denied key signed keeps revoking', async () => {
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
    const raw = stringifyToken(capability)

    const record = await createRevocationRecord({ signer: thief, jti: 'grant-1' })
    const backend = createMemoryRevocationBackend({ methods: registry(rotated) })
    await backend.add(record)

    const check = async (log: Array<SignedEvent>) => {
      const methods = registry(log)
      return await outcome(() => {
        return checkCapability({
          permission: { act: 'write', res: 'doc/1' },
          payload: { iss: holder.id, sub: did, cap: [raw] } as never,
          methods,
          verifyToken: createRevocationChecker({ backend, methods }),
        })
      })
    }

    const before = await check(rotated)
    const after = await check(revoked)
    expect(before).toMatch(/Token revoked/)
    expect(after).toMatch(/Token revoked/)
  })
})
