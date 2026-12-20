import { createUnsignedToken, signToken, verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
} from '../src/events.js'
import { createControllerIdentity } from '../src/identity.js'
import { decodeKey } from '../src/keys.js'
import { createControllerResolver } from '../src/resolver.js'

const seed = new Uint8Array(32).fill(7)

describe('verifying a token issued by a did:kokuin: profile', () => {
  test('verifyToken accepts a token signed by the current authority key', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const log = [inception]
    const did = didFromInception(inception.event)
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })
    const token = await signToken({
      signer: identity,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })

    const verified = await verifyToken({ keyPurpose: 'authority', token, methods: [resolver] })
    expect(verified.payload.hello).toBe('world')
    expect(verified.payload.iss).toBe(did)
  })

  test('without the registry the same token is unresolvable', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const log = [inception]
    const did = didFromInception(inception.event)

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })
    const token = await signToken({
      signer: identity,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })

    await expect(verifyToken({ keyPurpose: 'authority', token })).rejects.toThrow(
      `Unknown DID: ${did}`,
    )
    await expect(
      verifyToken({
        keyPurpose: 'authority',
        token,
        methods: [createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })],
      }),
    ).resolves.toBeDefined()
  })

  test('a token signed by the pre-rotation key is rejected once the log has reset', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const reset = await createReset({ seed, profile: 0, gen: 1 })

    const stale = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const token = await signToken({
      signer: stale,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })

    const recovered = createControllerResolver({
      loadLog: async () => ({ chain: [inception, reset], events: [] }),
    })
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [recovered], historic: true }),
    ).rejects.toThrow(/kid names a key outside the current generation/)
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [recovered] }),
    ).rejects.toThrow(/kid names a key that is not current/)

    const preReset = createControllerResolver({
      loadLog: async () => ({ chain: [inception], events: [] }),
    })
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [preReset] }),
    ).resolves.toBeDefined()
  })

  test('a token signed under a kid verifies end to end', async () => {
    const { did, log, controllerKey } = await (async () => {
      const inception = await createInception({ seed, profile: 0 })
      return {
        did: didFromInception(inception.event),
        log: [inception],
        controllerKey: inception.event.k[0] as string,
      }
    })()
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })
    const token = await signToken({
      signer: identity,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })
    expect(token.header.kid).toBe(keyTarget(controllerKey))

    const verified = await verifyToken({ keyPurpose: 'authority', token, methods: [resolver] })
    expect(verified.payload.iss).toBe(did)
    expect(verified.payload.hello).toBe('world')
    expect(verified.verifiedPublicKey).toEqual(decodeKey(controllerKey).publicKey)
    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority' } }),
    ).rejects.toMatchObject({
      name: 'IssuerKeyNotFoundError',
    })
  })

  test('a token signed by a revoked key is rejected under historic resolution too', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = inception.event.k[0] as string

    const thief = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const token = await signToken({
      signer: thief,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })
    expect(token.header.kid).toBe(keyTarget(leaked))

    const rotated = createControllerResolver({
      loadLog: async () => ({ chain: [inception, rotate], events: [] }),
    })
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [rotated], historic: true }),
    ).resolves.toBeDefined()

    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leaked)] },
    })
    const revoked = createControllerResolver({
      loadLog: async () => ({ chain: [inception, rotate, revoke], events: [] }),
    })
    const undenied = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [] },
    })
    const twiceRotated = createControllerResolver({
      loadLog: async () => ({ chain: [inception, rotate, undenied], events: [] }),
    })
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [twiceRotated], historic: true }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({ keyPurpose: 'authority', token, methods: [revoked], historic: true }),
    ).rejects.toThrow(/kid names a key the controller has revoked/)

    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate, revoke], events: [] },
    })
    const live = await signToken({
      signer: owner,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })
    await expect(
      verifyToken({ keyPurpose: 'authority', token: live, methods: [revoked] }),
    ).resolves.toBeDefined()
    await expect(
      verifyToken({ keyPurpose: 'authority', token: live, methods: [revoked], historic: true }),
    ).resolves.toBeDefined()
  })

  test('a token signed after the rotation verifies against the rotated log', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const log = [inception, rotate]
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })
    const token = await signToken({
      signer: identity,
      token: createUnsignedToken({ payload: { hello: 'world' } }),
    })

    const verified = await verifyToken({ keyPurpose: 'authority', token, methods: [resolver] })
    expect(verified.payload.iss).toBe(did)
    expect(verified.payload.hello).toBe('world')
  })
})
