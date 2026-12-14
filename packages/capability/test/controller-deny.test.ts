import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createReset,
  createRotate,
  didFromInception,
  foldLog,
  type SignedEvent,
  snapshotOf,
} from '@kokuin/controller'
import {
  createIdentity,
  createUnsignedToken,
  type DIDMethodResolver,
  encodePeer4,
  type MethodRegistry,
  normalizeDID,
  type SigningIdentity,
  signToken,
  stringifyToken,
  verifyToken,
  createSigningIdentity as writeIdentity,
} from '@kokuin/token'
import { beforeEach, describe, expect, test } from 'vitest'

import {
  AUDIENCE_REVOKED,
  checkCapability,
  createCapability,
  DEFAULT_MAX_DELEGATION_DEPTH,
  DENY_SET_UNAVAILABLE,
  now,
} from '../src/index.js'
import {
  authorityIdentity as createSigningIdentity,
  authorityIdentity as randomIdentity,
} from './authority-fixture.js'

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(31)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const controller = await createControllerIdentity({
  seed,
  profile: 0,
  log: { chain: [inception], events: [] },
})

const delegate = createSigningIdentity({ privateKey: new Uint8Array(32).fill(41) })
const bystander = createSigningIdentity({ privateKey: new Uint8Array(32).fill(43) })

let log: Array<SignedEvent> = [inception]
const methods: MethodRegistry = [
  createControllerResolver({
    loadLog: async (asked) => (asked === did ? { chain: log, events: [] } : undefined),
  }),
]

async function settle(prior: SignedEvent['event'], deny: Array<string>): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile: 0,
    did,
    prior,
    snapshot: { members: [], deny },
  })
}

async function revokeOf(target: string): Promise<SignedEvent> {
  return await settle(inception.event, [target])
}

async function mintFor(audience: SigningIdentity, signer = controller): Promise<string> {
  const capability = await createCapability({
    signer,
    payload: {
      sub: did,
      aud: audience.id,
      act: 'write',
      res: 'doc/1',
      exp: now() + 3600,
    },
    header: undefined,
    methods,
  })
  return stringifyToken(capability)
}

async function invoke(holder: SigningIdentity, ...chain: Array<string>): Promise<void> {
  await checkCapability({
    permission: { act: 'write', res: 'doc/1' },
    payload: { iss: holder.id, sub: did, cap: chain },
    methods,
  })
}

beforeEach(() => {
  log = [inception]
})

describe('a capability whose audience the profile has revoked', () => {
  test('verifies before the revoke and is rejected after it', async () => {
    const cap = await mintFor(delegate)
    await expect(invoke(delegate, cap)).resolves.toBeUndefined()

    log = [inception, await revokeOf(delegate.id)]
    await expect(invoke(delegate, cap)).rejects.toThrow(
      `Invalid capability: audience is revoked by the subject: ${delegate.id}`,
    )
  })

  test('a capability to an audience that was not revoked still verifies', async () => {
    const denied = await mintFor(delegate)
    const allowed = await mintFor(bystander)
    log = [inception, await revokeOf(delegate.id)]

    await expect(invoke(delegate, denied)).rejects.toThrow(/audience is revoked/)
    await expect(invoke(bystander, allowed)).resolves.toBeUndefined()
  })

  test('the denial survives a rotation that carries the state forward', async () => {
    const cap = await mintFor(delegate)
    const revoke = await revokeOf(delegate.id)
    const folded = await foldLog({ did, input: { chain: [inception, revoke], events: [] } })
    if (!folded.ok) throw new Error('did not fold')
    log = [
      inception,
      revoke,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: revoke.event,
        snapshot: snapshotOf({ state: at(folded.states, 1) }),
      }),
    ]

    await expect(invoke(delegate, cap)).rejects.toThrow(/audience is revoked/)
  })

  test('a snapshot leaving it out clears it', async () => {
    const cap = await mintFor(delegate)
    const revoke = await revokeOf(delegate.id)
    log = [inception, revoke, await settle(revoke.event, [])]

    await expect(invoke(delegate, cap)).resolves.toBeUndefined()
  })

  test('a reset clears it, and the profile can grant the same device again', async () => {
    const revoke = await revokeOf(delegate.id)
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    log = [inception, revoke, reset]

    const regranted = await mintFor(
      delegate,
      await createControllerIdentity({ seed, profile: 0, log: { chain: log, events: [] } }),
    )
    await expect(invoke(delegate, regranted)).resolves.toBeUndefined()
  })

  test('the denial applies at the head, not at the position the capability names', async () => {
    const backdated = await createCapability({
      signer: controller,
      payload: {
        sub: did,
        aud: delegate.id,
        act: 'write',
        res: 'doc/1',
        iat: now() - 3600,
        exp: now() + 3600,
      },
      header: undefined,
      methods,
    })
    log = [inception, await revokeOf(delegate.id)]

    await expect(invoke(delegate, stringifyToken(backdated))).rejects.toThrow(/audience is revoked/)
  })

  test('a did:peer:4 audience is denied under either spelling of its DID', async () => {
    const peer = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
      didMethod: 'peer:4',
    })
    expect(peer.longForm).not.toBe(peer.id)

    const capability = await createCapability({
      signer: controller,
      payload: { sub: did, aud: peer.longForm, act: 'write', res: 'doc/1', exp: now() + 3600 },
      header: undefined,
      methods,
    })
    const cap = stringifyToken(capability)
    const holder = { id: peer.longForm } as SigningIdentity

    await expect(invoke(holder, cap)).resolves.toBeUndefined()

    log = [inception, await revokeOf(peer.id)]
    await expect(invoke(holder, cap)).rejects.toThrow(/audience is revoked/)

    log = [inception, await revokeOf(peer.longForm)]
    await expect(invoke(holder, cap)).rejects.toThrow(/audience is revoked/)
  })
})

describe('a payload whose `sub` or `aud` is not a string', () => {
  test('is answered rather than crashing the deny check', async () => {
    log = [inception, await revokeOf(delegate.id)]
    const base = { act: 'write', res: 'doc/1' }

    for (const payload of [
      { iss: 42, sub: 42, aud: delegate.id, ...base },
      { iss: did, sub: did, aud: 42, ...base },
    ]) {
      await expect(
        checkCapability({ permission: base, payload: payload as never, methods }),
        JSON.stringify(payload),
      ).resolves.toBeUndefined()
    }

    await expect(
      checkCapability({
        permission: base,
        payload: { iss: did, sub: did, aud: delegate.id, ...base } as never,
        methods,
      }),
    ).rejects.toThrow(/audience is revoked/)
  })
})

describe('a revoked link in a delegation chain', () => {
  test('denies the leaf even when the leaf audience is not revoked', async () => {
    const manager = randomIdentity()
    const root = await createCapability({
      signer: controller,
      payload: { sub: did, aud: manager.id, act: 'write', res: '*', exp: now() + 3600 },
      header: undefined,
      methods,
    })
    const rootRaw = stringifyToken(root)
    const leaf = await createCapability({
      signer: manager,
      payload: {
        sub: did,
        aud: delegate.id,
        act: 'write',
        res: 'doc/1',
        exp: now() + 1800,
        cap: [rootRaw],
      },
      header: undefined,
      parentCapability: rootRaw,
      methods,
    })
    const leafRaw = stringifyToken(leaf)

    await expect(invoke(delegate, leafRaw, rootRaw)).resolves.toBeUndefined()

    log = [inception, await revokeOf(manager.id)]
    await expect(invoke(delegate, leafRaw, rootRaw)).rejects.toThrow(
      `Invalid capability: audience is revoked by the subject: ${manager.id}`,
    )
  })
})

describe('a capability presented directly, without an invocation', () => {
  test('is rejected once its audience is revoked', async () => {
    const cap = await createCapability({
      signer: controller,
      payload: { sub: did, aud: delegate.id, act: 'revoke', res: '*', exp: now() + 3600 },
      header: undefined,
      methods,
    })

    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: cap.payload,
        methods,
      }),
    ).resolves.toBeUndefined()

    log = [inception, await revokeOf(delegate.id)]
    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: cap.payload,
        methods,
      }),
    ).rejects.toThrow(/audience is revoked/)
  })

  test('a delegated one is rejected once its own audience is revoked', async () => {
    const manager = randomIdentity()
    const rootRaw = stringifyToken(
      await createCapability({
        signer: controller,
        payload: { sub: did, aud: manager.id, act: 'revoke', res: '*', exp: now() + 3600 },
        header: undefined,
        methods,
      }),
    )
    const leaf = await createCapability({
      signer: manager,
      payload: {
        sub: did,
        aud: delegate.id,
        act: 'revoke',
        res: '*',
        exp: now() + 1800,
        cap: [rootRaw],
      },
      header: undefined,
      parentCapability: rootRaw,
      methods,
    })

    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: leaf.payload,
        methods,
      }),
    ).resolves.toBeUndefined()

    log = [inception, await revokeOf(manager.id)]
    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: leaf.payload,
        methods,
      }),
    ).rejects.toThrow(`Invalid capability: audience is revoked by the subject: ${manager.id}`)

    log = [inception, await revokeOf(delegate.id)]
    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: leaf.payload,
        methods,
      }),
    ).rejects.toThrow(`Invalid capability: audience is revoked by the subject: ${delegate.id}`)
  })

  test('a delegated one grants only what it names, not what its parent named', async () => {
    const manager = randomIdentity()
    const rootRaw = stringifyToken(
      await createCapability({
        signer: controller,
        payload: { sub: did, aud: manager.id, act: 'revoke', res: '*', exp: now() + 3600 },
        header: undefined,
        methods,
      }),
    )
    const leaf = await createCapability({
      signer: manager,
      payload: {
        sub: did,
        aud: delegate.id,
        act: 'revoke',
        res: 'doc/1',
        exp: now() + 1800,
        cap: [rootRaw],
      },
      header: undefined,
      parentCapability: rootRaw,
      methods,
    })

    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/1' },
        payload: leaf.payload,
        methods,
      }),
    ).resolves.toBeUndefined()
    await expect(
      checkCapability({
        permission: { act: 'revoke', res: 'doc/2' },
        payload: leaf.payload,
        methods,
      }),
    ).rejects.toThrow('Invalid capability: permission not granted')
  })
})

describe('what the deny lookup costs a caller-supplied chain', () => {
  test('an over-long chain throws the depth error before any deny set is folded', async () => {
    let denyCalls = 0
    const inner = createControllerResolver({
      loadLog: async (asked) => {
        return asked === did ? { chain: log, events: [] } : { chain: [], events: [] }
      },
    })
    const counting: DIDMethodResolver = {
      method: 'kokuin',
      resolve: ({ did: asked, header }) => inner.resolve({ did: asked, header }),
      resolveHistoric: ({ did: asked, header }) =>
        inner.resolveHistoric?.({ did: asked, header }) as never,
      resolveDenySet: async (asked) => {
        denyCalls++
        return (await inner.resolveDenySet?.(asked)) ?? new Set<string>()
      },
    }
    const cap = await mintFor(delegate)
    const overlong = Array.from({ length: DEFAULT_MAX_DELEGATION_DEPTH + 40 }, () => 'not.a.token')

    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: { iss: delegate.id, sub: did, cap: [cap, ...overlong] },
        methods: [counting],
      }),
    ).rejects.toThrow(/exceeds maximum depth/)
    expect(denyCalls).toBe(0)

    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: { iss: delegate.id, sub: did, cap: [cap] },
        methods: [counting],
      }),
    ).resolves.toBeUndefined()
    expect(denyCalls).toBeGreaterThan(0)
  })
})

describe('accepted limits, pinned so that changing them has to be deliberate', () => {
  test('a resolver that omits the optional `resolveDenySet` disables the rule', async () => {
    log = [inception, await revokeOf(delegate.id)]
    const real = createControllerResolver({
      loadLog: async (asked) => {
        return asked === did ? { chain: log, events: [] } : { chain: [], events: [] }
      },
    })
    const wrapped: DIDMethodResolver = {
      method: 'kokuin',
      resolve: ({ did: asked, header }) => real.resolve({ did: asked, header }),
      resolveHistoric: ({ did: asked, header }) =>
        real.resolveHistoric?.({ did: asked, header }) as never,
    }
    const cap = await mintFor(delegate)
    const invocation = { iss: delegate.id, sub: did, cap: [cap] }

    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: invocation,
        methods: [real],
      }),
    ).rejects.toThrow(/audience is revoked/)
    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: invocation,
        methods: [wrapped],
      }),
    ).resolves.toBeUndefined()
  })

  test('a revoked device`s own plain token still verifies', async () => {
    const device = writeIdentity({ privateKey: new Uint8Array(32).fill(98) })
    log = [inception, await revokeOf(device.id)]
    expect((await at(methods, 0).resolveDenySet?.(did))?.has(device.id)).toBe(true)

    const token = await signToken({
      signer: device,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })
    await expect(
      verifyToken({ payloadType: 'mutation', token: stringifyToken(token), methods }),
    ).resolves.toMatchObject({
      payload: { iss: device.id },
    })
  })
})

describe('the deny set the resolver exposes', () => {
  test('is the head state: the latest snapshot, not an accumulation', async () => {
    const first = await revokeOf(delegate.id)
    const second = await settle(first.event, [bystander.id])
    log = [inception, first, second]

    const denied = await at(methods, 0).resolveDenySet?.(did)
    expect(denied).toBeDefined()
    expect([...(denied ?? [])]).toEqual([bystander.id, normalizeDID(bystander.id)])
  })

  test('is empty for a log that revokes nothing', async () => {
    expect([...((await at(methods, 0).resolveDenySet?.(did)) ?? [])]).toEqual([])
  })

  test('rejects an unknown DID rather than answering with an empty set', async () => {
    await expect(at(methods, 0).resolveDenySet?.('did:kokuin:zNope')).rejects.toThrow(/Unknown DID/)
  })
})

describe('a deny set nothing could answer for', () => {
  test('a did:kokuin subject with no registry is refused rather than waved through', async () => {
    log = [inception, await revokeOf(delegate.id)]
    const payload = {
      iss: did,
      sub: did,
      aud: delegate.id,
      act: 'write',
      res: 'doc/1',
      exp: now() + 3600,
    }

    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload,
        methods,
      }),
    ).rejects.toThrow(/audience is revoked/)

    await expect(
      checkCapability({ permission: { act: 'write', res: 'doc/1' }, payload }),
    ).rejects.toThrow(DENY_SET_UNAVAILABLE)
  })

  test('CONTROL — a subject that carries its own keys needs no registry', async () => {
    const selfIssued = randomIdentity()
    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: {
          iss: selfIssued.id,
          sub: selfIssued.id,
          aud: delegate.id,
          act: 'write',
          res: 'doc/1',
          exp: now() + 3600,
        },
      }),
    ).resolves.toBeUndefined()
  })
})

describe('canonical peer:4 audience revocation', () => {
  const { longForm, shortForm } = encodePeer4({
    '@context': ['https://www.w3.org/ns/did/v1'],
    verificationMethod: [
      { id: '#key-0', type: 'Multikey', publicKeyMultibase: at(inception.event.k, 0) },
    ],
    authentication: ['#key-0'],
  })

  test.each([
    { spelling: 'long', denied: longForm, aud: shortForm },
    { spelling: 'short', denied: shortForm, aud: longForm },
  ])(
    'refuses a $spelling-form denial with the other audience spelling',
    async ({ denied, aud }) => {
      const capability = await createCapability({
        signer: controller,
        payload: { sub: did, aud, act: 'write', res: 'doc/1', exp: now() + 3600 },
        header: undefined,
        methods,
      })
      const invocation = { iss: aud, sub: did, cap: [stringifyToken(capability)] }
      await expect(
        checkCapability({
          permission: { act: 'write', res: 'doc/1' },
          payload: invocation,
          methods,
        }),
      ).resolves.toBeUndefined()
      log = [inception, await revokeOf(denied)]
      await expect(
        checkCapability({
          permission: { act: 'write', res: 'doc/1' },
          payload: invocation,
          methods,
        }),
      ).rejects.toThrow(AUDIENCE_REVOKED)
    },
  )

  test.each([
    { spelling: 'long', denied: longForm, aud: shortForm },
    { spelling: 'short', denied: shortForm, aud: longForm },
  ])('refuses a raw third-party $spelling-form denial', async ({ denied, aud }) => {
    const real = at(methods, 0)
    const rawResolver: DIDMethodResolver = {
      ...real,
      resolveDenySet: async () => new Set([denied]),
    }
    await expect(
      checkCapability({
        permission: { act: 'write', res: 'doc/1' },
        payload: { iss: did, sub: did, aud, act: 'write', res: 'doc/1' },
        methods: [rawResolver],
      }),
    ).rejects.toThrow(AUDIENCE_REVOKED)
  })
})
