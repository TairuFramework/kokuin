import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
} from '@kokuin/controller'
import { type MethodRegistry, stringifyToken, verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { checkCapability, createCapability, now } from '../src/index.js'
import { authorityIdentity as randomIdentity } from './authority-fixture.js'

describe('a rotated-away authority key, at the capability path', () => {
  test('can it mint a fresh capability granting itself everything?', async () => {
    const seed = new Uint8Array(32).fill(31)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const fullLog = [inception, rotate]

    const methods: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => (asked === did ? { chain: fullLog, events: [] } : undefined),
      }),
    ]

    const stolen = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const thiefDevice = await randomIdentity()

    const minted = await createCapability({
      signer: stolen,
      payload: {
        sub: did,
        aud: thiefDevice.id,
        act: '*',
        res: '*',
        exp: now() + 3600,
      },
    })
    const raw = stringifyToken(minted)

    let tokenVerified = true
    try {
      await verifyToken({ payloadType: 'controller', token: raw, methods })
    } catch {
      tokenVerified = false
    }

    let granted = true
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zSomeoneElse' },
        payload: { iss: thiefDevice.id, sub: did, cap: [raw] } as never,
        methods,
      })
    } catch {
      granted = false
    }

    expect(tokenVerified).toBe(false)
    expect(granted).toBe(true)

    const leakedKey = inception.event.k[0]
    if (leakedKey === undefined) throw new Error('expected inception key')
    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const remediedLog = [inception, rotate, revoke]
    const remedied: MethodRegistry = [
      createControllerResolver({
        loadLog: async (asked) => (asked === did ? { chain: remediedLog, events: [] } : undefined),
      }),
    ]

    let grantedAfterRevoke = true
    let refusal = ''
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zSomeoneElse' },
        payload: { iss: thiefDevice.id, sub: did, cap: [raw] } as never,
        methods: remedied,
      })
    } catch (err) {
      grantedAfterRevoke = false
      refusal = (err as Error).message
    }

    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: remediedLog, events: [] },
    })
    const honestDevice = await randomIdentity()
    const honest = stringifyToken(
      await createCapability({
        signer: owner,
        payload: {
          sub: did,
          aud: honestDevice.id,
          act: '*',
          res: '*',
          exp: now() + 3600,
        },
      }),
    )
    let honestGranted = true
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zSomeoneElse' },
        payload: { iss: honestDevice.id, sub: did, cap: [honest] } as never,
        methods: remedied,
      })
    } catch {
      honestGranted = false
    }

    expect(honestGranted).toBe(true)
    expect(grantedAfterRevoke).toBe(false)
    expect(refusal).toContain('has revoked')
    expect(refusal).toContain(keyTarget(leakedKey))
  })
})
