import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
} from '@kokuin/controller'
import {
  createSigningIdentityForDID,
  type MethodRegistry,
  randomPrivateKey,
  stringifyToken,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import {
  checkCapability,
  createCapability,
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  now,
} from '../src/index.js'
import { authorityIdentity as randomIdentity } from './authority-fixture.js'

const seed = new Uint8Array(32).fill(41)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const rotate = await createRotate({
  seed,
  profile: 0,
  did,
  prior: inception.event,
  snapshot: { members: [], deny: [] },
})
const leakedKey = inception.event.k[0]
if (leakedKey === undefined) throw new Error('expected inception key')

describe('key revocation, independently', () => {
  test('the denial stops the leaked key and leaves the live key working', async () => {
    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const denied: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate, revoke], events: [] } : undefined
        },
      }),
    ]

    const thief = await randomIdentity()
    const stolenIdentity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const stolen = stringifyToken(
      await createCapability({
        signer: stolenIdentity,
        payload: {
          sub: did,
          aud: thief.id,
          act: '*',
          res: '*',
          exp: now() + 3600,
        },
      }),
    )

    let stolenRefusal = 'ACCEPTED'
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zAnyone' },
        payload: { iss: thief.id, sub: did, cap: [stolen] } as never,
        methods: denied,
      })
    } catch (err) {
      stolenRefusal = (err as Error).message
    }

    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate, revoke], events: [] },
    })
    const good = await randomIdentity()
    const honest = stringifyToken(
      await createCapability({
        signer: owner,
        payload: {
          sub: did,
          aud: good.id,
          act: '*',
          res: '*',
          exp: now() + 3600,
        },
      }),
    )
    let honestRefusal = 'ACCEPTED'
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zAnyone' },
        payload: { iss: good.id, sub: did, cap: [honest] } as never,
        methods: denied,
      })
    } catch (err) {
      honestRefusal = (err as Error).message
    }

    expect(stolenRefusal).not.toBe('ACCEPTED')
    expect(stolenRefusal).toContain('revoked')
    expect(honestRefusal).toBe('ACCEPTED')
  })

  test('what denying a key does to the revocation records it had already signed', async () => {
    const before: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate], events: [] } : undefined
        },
      }),
    ]
    const issuer = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const holder = await randomIdentity()
    const grant = stringifyToken(
      await createCapability({
        signer: issuer,
        payload: {
          sub: did,
          aud: holder.id,
          act: 'read',
          res: 'doc:A',
          exp: now() + 3600,
          jti: 'grant-1',
        } as never,
      }),
    )

    const backend = createMemoryRevocationBackend({ methods: before })
    await backend.add(await createRevocationRecord({ signer: issuer, jti: 'grant-1' }))
    const checker = createRevocationChecker({ backend, methods: before })

    const invoke = async (methods: MethodRegistry) => {
      try {
        await checkCapability({
          permission: { act: 'read', res: 'doc:A' },
          payload: { iss: holder.id, sub: did, cap: [grant] } as never,
          methods,
          verifyToken: checker,
        })
        return 'ACCEPTED'
      } catch (err) {
        return (err as Error).message
      }
    }

    const beforeDenial = await invoke(before)

    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const after: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate, revoke], events: [] } : undefined
        },
      }),
    ]
    const afterDenial = await invoke(after)

    expect(beforeDenial).not.toBe('ACCEPTED')
    expect(afterDenial).not.toBe('ACCEPTED')
  })

  test('a LIVE-key grant, revoked by a record the denied key signed', async () => {
    const before: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate], events: [] } : undefined
        },
      }),
    ]
    const live = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate], events: [] },
    })
    const leaked = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const holder = await randomIdentity()
    const grant = stringifyToken(
      await createCapability({
        signer: live,
        payload: {
          sub: did,
          aud: holder.id,
          act: 'read',
          res: 'doc:B',
          exp: now() + 3600,
          jti: 'grant-2',
        } as never,
      }),
    )

    const backend = createMemoryRevocationBackend({ methods: before })
    await backend.add(await createRevocationRecord({ signer: leaked, jti: 'grant-2' }))

    const invoke = async (methods: MethodRegistry) => {
      try {
        await checkCapability({
          permission: { act: 'read', res: 'doc:B' },
          payload: { iss: holder.id, sub: did, cap: [grant] } as never,
          methods,
          verifyToken: createRevocationChecker({ backend, methods }),
        })
        return 'ACCEPTED'
      } catch (err) {
        return (err as Error).message
      }
    }

    const beforeDenial = await invoke(before)

    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const after: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate, revoke], events: [] } : undefined
        },
      }),
    ]
    const afterDenial = await invoke(after)

    expect(beforeDenial).not.toBe('ACCEPTED')
    expect(afterDenial).not.toBe('ACCEPTED')
  })

  test('CONTROL — a record naming a key the log never published is still ignored', async () => {
    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const methods: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => {
          return asked === did ? { chain: [inception, rotate, revoke], events: [] } : undefined
        },
      }),
    ]

    const live = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate, revoke], events: [] },
    })
    const holder = await randomIdentity()
    const grant = stringifyToken(
      await createCapability({
        signer: live,
        payload: {
          sub: did,
          aud: holder.id,
          act: 'read',
          res: 'doc:C',
          exp: now() + 3600,
          jti: 'grant-3',
        } as never,
      }),
    )

    const signingPrivateKey = randomPrivateKey()
    const impostor = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(signingPrivateKey),
      id: did,
      privateKey: signingPrivateKey,
    })
    const planted = await createRevocationRecord({ signer: impostor, jti: 'grant-3' })
    const untrusted = {
      add: async () => {},
      get: async ({ jti }: { jti: string }) => (jti === 'grant-3' ? planted : undefined),
    }

    let outcome = 'ACCEPTED'
    try {
      await checkCapability({
        permission: { act: 'read', res: 'doc:C' },
        payload: { iss: holder.id, sub: did, cap: [grant] } as never,
        methods,
        verifyToken: createRevocationChecker({ backend: untrusted, methods }),
      })
    } catch (err) {
      outcome = (err as Error).message
    }

    expect(outcome).toBe('ACCEPTED')
  })
})
