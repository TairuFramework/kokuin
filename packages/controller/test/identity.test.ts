import { nobleCrypto } from '@kokuin/crypto'
import { encodePublicKey, isKEMIdentity, KEMKeyNotHeldError } from '@kokuin/token'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import { describe, expect, test, vi } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { agreementPath, authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import { createRevoke, type EpochEvent } from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type InceptionEvent,
  keyTarget,
  type RotateEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { createControllerIdentity } from '../src/identity.js'
import { type ControllerLog, pruneLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'
import { buildTwoKeyLog } from './two-key-log.js'

const seed = new Uint8Array(32).fill(7)
const peer = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

function authorityKey(gen: number, seq: number): string {
  return encodePublicKey({
    publicKey: deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen, seq }),
      alg: 'ML-DSA-65-Ed25519',
    }).publicKey,
    alg: 'ML-DSA-65-Ed25519',
  })
}

describe('createControllerIdentity()', () => {
  test('binds the identity to the did:kokuin: DID, not a did:key:', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })

    expect(identity.id).toBe(did)

    const signed = await identity.signToken({ payload: { hello: 'world' } })
    expect(signed.payload.iss).toBe(did)
  })

  test('keeps the payload issuer guard', async () => {
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [await createInception({ seed, profile: 0 })], events: [] },
    })
    await expect(
      identity.signToken({
        payload: { iss: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK' },
      }),
    ).rejects.toThrow(/issuer does not match signer/)
  })

  test('signs with the rotated key after a rotation, not the inception key', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate], events: [] },
    })
    const publicKey = encodePublicKey({ publicKey: identity.publicKey, alg: 'ML-DSA-65-Ed25519' })

    expect(publicKey).toBe(rotate.event.k[0])
    expect(publicKey).toBe(authorityKey(0, 1))
    expect(publicKey).not.toBe(inception.event.k[0])
    expect(publicKey).not.toBe(authorityKey(0, 0))
  })

  test('refuses a log that does not fold rather than signing with a stale key', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const forged = { ...rotate, event: { ...rotate.event, k: [inception.event.k[0]] } }

    await expect(async () => {
      return await createControllerIdentity({
        seed,
        profile: 0,
        log: { chain: [inception, forged], events: [] },
      })
    }).rejects.toThrow(/invalid rotate/)
  })

  test('refuses an empty log', async () => {
    await expect(async () => {
      return await createControllerIdentity({ seed, profile: 0, log: { chain: [], events: [] } })
    }).rejects.toThrow(/empty log/)
  })

  test('refuses a bare event array, the shape a log had before epochs', async () => {
    const legacy = [await createInception({ seed, profile: 0 })] as unknown as ControllerLog
    await expect(
      async () => await createControllerIdentity({ seed, profile: 0, log: legacy }),
    ).rejects.toThrow(/malformed log/)
  })

  test('signs from the chain whatever epoch events ride along', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const head = await foldLog({ did, input: { chain: [inception], events: [] } })
    if (!head.ok) throw new Error('did not fold')
    const revoke = await createRevoke({
      signer: { root: { seed, profile: 0 } },
      did,
      head: head.head,
      parents: [head.head.epoch],
      target: peer,
    })
    const bare = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const withEpoch = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [revoke, {}] as Array<SignedEvent<EpochEvent>> },
    })
    expect(withEpoch.publicKey).toEqual(bare.publicKey)
  })

  test('refuses a log whose first event is not an inception', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })

    await expect(async () => {
      return await createControllerIdentity({
        seed,
        profile: 0,
        log: { chain: [rotate], events: [] },
      })
    }).rejects.toThrow(/must be an inception/)
  })

  test('refuses a seed that does not control this log', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const other = new Uint8Array(32).fill(9)

    await expect(async () => {
      return await createControllerIdentity({
        seed: other,
        profile: 0,
        log: { chain: [inception], events: [] },
      })
    }).rejects.toThrow(/is not one of the current authority keys/)
  })

  test('refuses the wrong profile index for this log', async () => {
    const inception = await createInception({ seed, profile: 0 })

    await expect(async () => {
      return await createControllerIdentity({
        seed,
        profile: 1,
        log: { chain: [inception], events: [] },
      })
    }).rejects.toThrow(/is not one of the current authority keys/)
  })

  test('refuses a log carrying a chain revoke, which the root chain no longer has', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const revoke = {
      event: {
        v: 1,
        t: 'rev',
        i: did,
        g: 0,
        s: 1,
        p: digestOf(inception.event),
        crit: true,
        x: peer,
      },
      sigs: ['AAAA'],
    } as unknown as SignedEvent
    const log = [inception, revoke]

    await expect(async () => {
      return await createControllerIdentity({ seed, profile: 0, log: { chain: log, events: [] } })
    }).rejects.toThrow(/malformed log/)
  })
})

describe('createControllerIdentity() kid', () => {
  test('stamps the kid of the key it signs with', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })

    const signed = await identity.signToken({ payload: { hello: 'world' } })
    expect(signed.header.kid).toBe(keyTarget(inception.event.k[0] as string))
  })

  test('stamps the rotated key after a rotation, not the retired one', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })

    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate], events: [] },
    })
    const signed = await identity.signToken({ payload: { hello: 'world' } })

    expect(signed.header.kid).toBe(keyTarget(rotate.event.k[0] as string))
    expect(signed.header.kid).not.toBe(keyTarget(inception.event.k[0] as string))
  })

  test('refuses a log publishing two signing keys', async () => {
    const { log } = await buildTwoKeyLog(seed)
    await expect(
      createControllerIdentity({ seed, profile: 0, log: { chain: log, events: [] } }),
    ).rejects.toThrow(/invalid inception/)
  })

  test('keeps caller header fields alongside the kid', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })

    const signed = await identity.signToken({
      payload: { hello: 'world' },
      header: { cty: 'application/x' },
    })
    expect(signed.header.cty).toBe('application/x')
    expect(signed.header.kid).toBe(keyTarget(inception.event.k[0] as string))
  })

  test('an explicit undefined kid in the caller header does not erase the stamp', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })

    const signed = await identity.signToken({
      payload: { hello: 'world' },
      header: { kid: undefined },
    })
    expect(signed.header.kid).toBe(keyTarget(inception.event.k[0] as string))
  })

  test('accepts a caller kid that names the key it signs with', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const kid = keyTarget(inception.event.k[0] as string)

    const signed = await identity.signToken({ payload: { hello: 'world' }, header: { kid } })
    expect(signed.header.kid).toBe(kid)
  })

  test('refuses a caller kid naming any other key', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const log = [inception]
    const controllerKey = inception.event.k[0] as string
    const cosignerKey = authorityKey(0, 1)
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })

    await expect(
      identity.signToken({
        payload: { hello: 'world' },
        header: { kid: keyTarget(cosignerKey) },
      }),
    ).rejects.toThrow(
      `Controller identity: cannot sign under kid ${keyTarget(cosignerKey)}, this identity holds ${keyTarget(controllerKey)}`,
    )
  })

  test('refuses a caller kid passed as the key-selection option too', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const log = [inception]
    const controllerKey = inception.event.k[0] as string
    const cosignerKey = authorityKey(0, 1)
    const identity = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: log, events: [] },
    })

    await expect(
      identity.signToken({ payload: { hello: 'world' }, kid: keyTarget(cosignerKey) }),
    ).rejects.toThrow(
      `Controller identity: cannot sign under kid ${keyTarget(cosignerKey)}, this identity holds ${keyTarget(controllerKey)}`,
    )
  })
})

describe('controller identity is a KEMIdentity', () => {
  test('the seed path yields signing and key agreement bound to the controller DID', async () => {
    const seed = new Uint8Array(32).fill(11)
    const profile = 0
    const inception = await createInception({ seed, profile })
    const did = didFromInception(inception.event)

    const identity = await createControllerIdentity({
      seed,
      profile,
      log: { chain: [inception], events: [] },
    })

    expect(identity.id).toBe(did)
    expect(isKEMIdentity(identity)).toBe(true)
    const token = await identity.signToken({ payload: { sub: 'x' } })
    expect(token.header.kid).toBe(keyTarget(inception.event.k[0] as string))
  })

  test('rejects a state whose agreement set omits the derived key', async () => {
    const seed = new Uint8Array(32).fill(12)
    const profile = 0
    const current = deriveKeyPair({
      seed,
      path: authorityPath({ profile, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const next = deriveKeyPair({
      seed,
      path: authorityPath({ profile, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    const recovery = deriveKeyPair({ seed, path: recoveryPath(profile), alg: 'ML-DSA-65-Ed25519' })
    const foreignAgreement = deriveKeyPair({
      seed: new Uint8Array(32).fill(13),
      path: agreementPath({ profile, gen: 0, seq: 0 }),
      alg: 'X-Wing',
    })
    const event: InceptionEvent = {
      v: 1,
      t: 'icp',
      g: 0,
      s: 0,
      crit: true,
      k: [encodePublicKey({ publicKey: current.publicKey, alg: 'ML-DSA-65-Ed25519' })],
      ka: [encodePublicKey({ publicKey: foreignAgreement.publicKey, alg: 'X-Wing' })],
      n: [digestOf(encodePublicKey({ publicKey: next.publicKey, alg: 'ML-DSA-65-Ed25519' }))],
      kt: 1,
      nt: 1,
      r: digestOf(encodePublicKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    }
    const tampered = {
      event,
      sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: current.privateKey }]),
    }

    await expect(async () => {
      return await createControllerIdentity({
        seed,
        profile,
        log: { chain: [tampered], events: [] },
      })
    }).rejects.toThrow(/agreement key is not one of the current agreement keys/)
  })
})

test('decapsulates a ka from an earlier rotation and an earlier reset generation', async () => {
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const key = inception.event.ka[0]
  if (key === undefined) throw new Error('Missing ka')
  const chain: Array<SignedEvent<InceptionEvent | RotateEvent>> = [inception]
  const prior = inception.event
  const first = deriveKeyPair({
    seed,
    path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })
  const sealed = xwing.encapsulate(first.publicKey)
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior,
    snapshot: { members: [], deny: [] },
  })
  chain.push(rotate)
  const second = await createRotate({
    seed,
    profile: 0,
    did,
    prior: rotate.event,
    snapshot: { members: [], deny: [] },
  })
  chain.push(second, await createReset({ seed, profile: 0, gen: 1 }))
  const identity = await createControllerIdentity({ seed, profile: 0, log: { chain, events: [] } })
  expect(isKEMIdentity(identity)).toBe(true)
  if (!isKEMIdentity(identity)) throw new Error('Expected KEM identity')
  expect(await identity.decapsulate({ enc: sealed.cipherText, key })).toEqual(sealed.sharedSecret)
  const folded = await foldLog({ did, input: { chain, events: [] } })
  if (!folded.ok) throw new Error('Invalid log')
  expect(folded.head.agreementHistory).toEqual(
    chain.map(({ event }, index) => ({
      keyGen: index === 3 ? 1 : 0,
      keySeq: index === 3 ? 0 : index,
      key: event.ka[0],
    })),
  )
})

test('refuses a key the log never published', async () => {
  const inception = await createInception({ seed, profile: 0 })
  const identity = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  if (!isKEMIdentity(identity)) throw new Error('Expected KEM identity')
  const pair = deriveKeyPair({
    seed,
    path: agreementPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'X-Wing',
  })
  const sealed = xwing.encapsulate(pair.publicKey)
  await expect(
    identity.decapsulate({
      enc: sealed.cipherText,
      key: encodePublicKey({ alg: 'X-Wing', publicKey: pair.publicKey }),
    }),
  ).rejects.toBeInstanceOf(KEMKeyNotHeldError)
})

test('decapsulates with a denied ka', async () => {
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const key = inception.event.ka[0]
  if (key === undefined) throw new Error('Missing ka')
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [keyTarget(key)] },
  })
  const log: ControllerLog = { chain: [inception, rotate], events: [] }
  const folded = await foldLog({ did, input: log })
  if (!folded.ok) throw new Error('Invalid log')
  expect(folded.head.deny.has(keyTarget(key))).toBe(true)
  const pair = deriveKeyPair({
    seed,
    path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })
  const sealed = xwing.encapsulate(pair.publicKey)
  const resolver = createControllerResolver({ loadLog: async () => log })
  const keys = await resolver.resolveAgreementKey?.(did)
  expect(keys?.map(({ encoded }) => encoded)).toEqual(rotate.event.ka)
  const identity = await createControllerIdentity({ seed, profile: 0, log })
  expect(await identity.decapsulate({ enc: sealed.cipherText, key })).toEqual(sealed.sharedSecret)
})

test('uses provider X-Wing operations for historical decapsulation after pruning', async () => {
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [] },
  })
  const reset = await createReset({ seed, profile: 0, gen: 1 })
  const key = rotate.event.ka[0]
  if (key === undefined) throw new Error('Missing ka')
  const pair = deriveKeyPair({
    seed,
    path: agreementPath({ profile: 0, gen: 0, seq: 1 }),
    alg: 'X-Wing',
  })
  const sealed = xwing.encapsulate(pair.publicKey)
  let receivedSeed: Uint8Array | undefined
  let receivedSecret: Uint8Array | undefined
  const xwingDeriveKeyPair = vi.fn(async ({ seed }: { seed: Uint8Array }) => {
    receivedSeed = new Uint8Array(seed)
    return xwing.keygen(seed)
  })
  const xwingDecapsulate = vi.fn(
    async ({ enc, secretKey }: { enc: Uint8Array; secretKey: Uint8Array }) => {
      receivedSecret = new Uint8Array(secretKey)
      return xwing.decapsulate(enc, secretKey)
    },
  )
  const crypto = { ...nobleCrypto, xwingDeriveKeyPair, xwingDecapsulate }
  const log = await pruneLog({ did, input: { chain: [inception, rotate, reset], events: [] } })
  const identity = await createControllerIdentity({ seed, profile: 0, log, crypto })
  expect(await identity.decapsulate({ enc: sealed.cipherText, key })).toEqual(sealed.sharedSecret)
  expect(xwingDeriveKeyPair).toHaveBeenCalledOnce()
  expect(xwingDecapsulate).toHaveBeenCalledOnce()
  expect(xwingDecapsulate.mock.calls[0]?.[0].enc).toEqual(sealed.cipherText)
  expect(receivedSeed?.length).toBe(pair.privateKey.length)
  expect(receivedSecret?.length).toBe(pair.privateKey.length)
  expect(receivedSeed?.every((byte, i) => byte === pair.privateKey[i])).toBe(true)
  expect(receivedSecret?.every((byte, i) => byte === pair.privateKey[i])).toBe(true)
})

test('refuses historical published keys that do not match the seed-derived public key', async () => {
  const original = await createInception({ seed, profile: 0 })
  const foreign = xwing.keygen(new Uint8Array(32).fill(99))
  const key = encodePublicKey({ alg: 'X-Wing', publicKey: foreign.publicKey })
  const event = { ...original.event, ka: [key] }
  const authority = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const inception = {
    event,
    sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: authority.privateKey }]),
  }
  const did = didFromInception(event)
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior: event,
    snapshot: { members: [], deny: [] },
  })
  const identity = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception, rotate], events: [] },
  })
  const sealed = xwing.encapsulate(foreign.publicKey)
  await expect(identity.decapsulate({ enc: sealed.cipherText, key })).rejects.toThrow(
    /does not match published key/,
  )
})
