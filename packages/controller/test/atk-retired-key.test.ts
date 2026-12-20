import { compositePublicKey } from '@kokuin/crypto'
import { createSigningIdentityForDID, stringifyToken, verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '../src/events.js'
import { encodeKey } from '../src/keys.js'
import { createControllerResolver } from '../src/resolver.js'

type MintWithKeyAtParams = {
  did: string
  gen: number
  seq: number
  keySeed?: Uint8Array<ArrayBuffer>
}

const seed = new Uint8Array(32).fill(1)
const strangerSeed = new Uint8Array(32).fill(88)

function registry(log: Array<SignedEvent>, did: string) {
  return [
    createControllerResolver({
      loadLog: async (asked) => (asked === did ? { chain: log, events: [] } : undefined),
    }),
  ]
}

async function mintWithKeyAt({ did, gen, seq, keySeed = seed }: MintWithKeyAtParams) {
  const pair = deriveKeyPair({
    seed: keySeed,
    path: authorityPath({ profile: 0, gen, seq }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const identity = createSigningIdentityForDID({
    alg: 'ML-DSA-65-Ed25519',
    publicKey: compositePublicKey(pair.privateKey),
    id: did as never,
    privateKey: pair.privateKey,
  })
  const token = await identity.signToken({
    payload: { hello: 'world' },
    header: { kid: keyTarget(encodeKey({ publicKey: pair.publicKey, alg: 'ML-DSA-65-Ed25519' })) },
  })
  return stringifyToken(token)
}

describe('ATTACK: does a rotate retire a compromised signing key?', () => {
  test('ROW 1 (closed): after two rotations, the ORIGINAL key mints nothing that verifies', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const rot2 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot1.event,
      snapshot: { members: [], deny: [] },
    })
    const log = [icp, rot1, rot2]

    const stolen = await mintWithKeyAt({ did, gen: 0, seq: 0 })
    let error: unknown
    const verified = await verifyToken({
      payloadType: 'controller',
      token: stolen,
      methods: registry(log, did),
    }).catch((e) => {
      error = e
      return undefined
    })
    expect(verified).toBeUndefined()
    expect((error as Error).message).toMatch(/kid names a key that is not current/)

    const live = await mintWithKeyAt({ did, gen: 0, seq: 2 })
    const ok = await verifyToken({
      payloadType: 'controller',
      token: live,
      methods: registry(log, did),
    })
    expect(ok.payload.hello).toBe('world')
  })

  test('ROW 2 (control): a `kid` the profile NEVER published is refused', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const log = [icp, rot1]
    const stranger = await mintWithKeyAt({ did, gen: 0, seq: 0, keySeed: strangerSeed })
    let error: unknown
    await verifyToken({
      payloadType: 'controller',
      token: stranger,
      methods: registry(log, did),
    }).catch((e) => {
      error = e
    })
    expect(error).toBeInstanceOf(Error)
  })

  test('ROW 3 (control): after a RESET the same retired key is refused', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const stolen = await mintWithKeyAt({ did, gen: 0, seq: 0 })

    await verifyToken({
      payloadType: 'controller',
      token: stolen,
      methods: registry([icp, rot1], did),
      historic: true,
    })

    let error: unknown
    await verifyToken({
      payloadType: 'controller',
      token: stolen,
      methods: registry([icp, rot1, reset], did),
      historic: true,
    }).catch((e) => {
      error = e
    })
    expect(error).toBeInstanceOf(Error)
  })

  test('ROW 4 (closed): a rotate carrying an empty deny snapshot retires the key too', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const stolen = await mintWithKeyAt({ did, gen: 0, seq: 0 })
    let error: unknown
    const verified = await verifyToken({
      payloadType: 'controller',
      token: stolen,
      methods: registry([icp, rot1], did),
    }).catch((e) => {
      error = e
      return undefined
    })
    expect(verified).toBeUndefined()
    expect((error as Error).message).toMatch(/kid names a key that is not current/)
  })

  test('ROW 5 (the other half): the same token still verifies under the historic opt-in', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const rot2 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot1.event,
      snapshot: { members: [], deny: [] },
    })
    const log = [icp, rot1, rot2]

    const issued = await mintWithKeyAt({ did, gen: 0, seq: 0 })
    const verified = await verifyToken({
      payloadType: 'controller',
      token: issued,
      methods: registry(log, did),
      historic: true,
    })
    expect(verified.payload.hello).toBe('world')

    const stranger = await mintWithKeyAt({ did, gen: 0, seq: 0, keySeed: strangerSeed })
    let error: unknown
    await verifyToken({
      payloadType: 'controller',
      token: stranger,
      methods: registry(log, did),
      historic: true,
    }).catch((e) => {
      error = e
    })
    expect(error).toBeInstanceOf(Error)
  })

  test('ROW 6 (closed): a later rotate cannot un-retire a key an earlier rotate denied', async () => {
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const retired = keyTarget(icp.event.k[0] as string)
    const rot1 = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [retired] },
    })
    const stolen = await mintWithKeyAt({ did, gen: 0, seq: 0 })
    await expect(
      verifyToken({
        payloadType: 'controller',
        token: stolen,
        methods: registry([icp, rot1], did),
        historic: true,
      }),
    ).rejects.toThrow(/kid names a key the controller has revoked/)

    const dropping = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot1.event,
      snapshot: { members: [], deny: [] },
    })
    await expect(
      verifyToken({
        payloadType: 'controller',
        token: stolen,
        methods: registry([icp, rot1, dropping], did),
        historic: true,
      }),
    ).rejects.toThrow(/snapshot drops a retired key denial/)

    const keeping = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot1.event,
      snapshot: { members: [], deny: [retired] },
    })
    await expect(
      verifyToken({
        payloadType: 'controller',
        token: stolen,
        methods: registry([icp, rot1, keeping], did),
        historic: true,
      }),
    ).rejects.toThrow(/kid names a key the controller has revoked/)
    const live = await mintWithKeyAt({ did, gen: 0, seq: 2 })
    await expect(
      verifyToken({
        payloadType: 'controller',
        token: live,
        methods: registry([icp, rot1, keeping], did),
      }),
    ).resolves.toBeDefined()
  })
})
