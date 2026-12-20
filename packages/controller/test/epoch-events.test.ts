import { encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import {
  type AddEvent,
  createAdd,
  createRemove,
  createRenew,
  createRevoke,
  type EpochEvent,
  isEpochEventShape,
  verifyEpochSignature,
} from '../src/epoch-events.js'
import { createInception, createRotate, didFromInception, type SignedEvent } from '../src/events.js'
import { foldLog, type KeyState, snapshotOf } from '../src/fold.js'
import { decodeKey } from '../src/keys.js'
import {
  DEFAULT_LEASE_SECONDS,
  MAX_EVENT_BYTES,
  MAX_EVENT_PARENTS,
  MAX_EVENT_SIGNATURES,
} from '../src/limits.js'
import { memberAuthorityKey, memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const seed = new Uint8Array(32).fill(1)
const profile = 0
const inception = await createInception({ seed, profile })
const did = didFromInception(inception.event)

async function headOf(events: Array<SignedEvent>): Promise<KeyState> {
  const result = await foldLog({ did, input: { chain: events, events: [] } })
  if (!result.ok) {
    throw new Error(`fixture log does not fold: ${result.reason}`)
  }
  const state = result.states.at(-1)
  if (state === undefined) {
    throw new Error('fixture log folded to no state')
  }
  return state
}

function memberKeyPair(): { privateKey: Uint8Array; key: string; did: string } {
  const privateKey = ed25519.utils.randomSecretKey()
  const key = encodePublicKey({ publicKey: ed25519.getPublicKey(privateKey), alg: 'EdDSA' })
  return { privateKey, key, did: memberDID(key) }
}

const head = await headOf([inception])
const m = memberKeyPair()
const other = memberKeyPair()
const member = { did: m.did, key: m.key, lease: 1_800_000_000 }
const memberSigner = { member: { authorityPrivateKey: memberAuthorityPrivateKey(m.key), add: 'A' } }

function withEvent(
  signed: SignedEvent<AddEvent>,
  mutate: (event: Record<string, unknown>) => void,
): unknown {
  const event: Record<string, unknown> = { ...signed.event }
  mutate(event)
  return { ...signed, event }
}

describe('builders', () => {
  test('a root add names the epoch and its parents and verifies under the chain keys', async () => {
    const add = await createAdd({ seed, profile, did, head, parents: [head.epoch], member })
    expect(add.event).toMatchObject({
      v: 1,
      t: 'add',
      i: did,
      g: head.gen,
      e: head.epoch,
      p: [head.epoch],
      crit: true,
      did: m.did,
      key: m.key,
      lease: member.lease,
    })
    expect(add.event.by).toBeUndefined()
    expect('by' in add.event).toBe(false)
    expect(isEpochEventShape(add)).toBe(true)
    expect(await verifyEpochSignature({ signed: add, signer: { rootKeys: head.keys } })).toBe(true)
  })

  test('a root signer derives the key at the head`s key position, not the inception`s', async () => {
    const rot = await createRotate({
      seed,
      profile,
      did,
      prior: inception.event,
      snapshot: snapshotOf({ state: head }),
    })
    const rotated = await headOf([inception, rot])
    const add = await createAdd({
      seed,
      profile,
      did,
      head: rotated,
      parents: [rotated.epoch],
      member,
    })
    expect(await verifyEpochSignature({ signed: add, signer: { rootKeys: rotated.keys } })).toBe(
      true,
    )
    expect(await verifyEpochSignature({ signed: add, signer: { rootKeys: head.keys } })).toBe(false)
  })

  test('a root signer whose key the head does not publish is refused at build time', async () => {
    const rot = await createRotate({
      seed,
      profile,
      did,
      prior: inception.event,
      snapshot: snapshotOf({ state: head }),
    })
    const rotated = await headOf([inception, rot])
    const stale = { ...rotated, keySeq: 0 }
    await expect(async () => {
      return await createAdd({ seed, profile, did, head: stale, parents: [stale.epoch], member })
    }).rejects.toThrow(/not the head's only/)
  })

  test('a root signer is refused when the head publishes more keys than the one it derives', async () => {
    const wider = { ...head, keys: [...head.keys, m.key] }
    await expect(async () => {
      return await createAdd({ seed, profile, did, head: wider, parents: [wider.epoch], member })
    }).rejects.toThrow(/only published key/)
  })

  test('a member revoke names its signer and verifies only under the pinned key', async () => {
    const rev = await createRevoke({
      signer: memberSigner,
      did,
      head,
      parents: [head.epoch],
      target: 'did:key:zX',
    })
    expect(rev.event).toMatchObject({ t: 'rev', x: 'did:key:zX', e: head.epoch, crit: true })
    expect(rev.event.by).toBe('A')
    expect(isEpochEventShape(rev)).toBe(true)
    expect(
      await verifyEpochSignature({
        signed: rev,
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(true)
    expect(
      await verifyEpochSignature({
        signed: rev,
        signer: {
          memberAuthorityKey: memberAuthorityKey(other.did),
        },
      }),
    ).toBe(false)
  })

  test('a root renew, remove and revoke carry no signer reference', async () => {
    const root = { root: { seed, profile } }
    const parents = [head.epoch]
    const built = [
      await createRenew({
        signer: root,
        did,
        head,
        parents,
        add: 'A',
        lease: DEFAULT_LEASE_SECONDS,
      }),
      await createRemove({ signer: root, did, head, parents, add: 'A' }),
      await createRevoke({ signer: root, did, head, parents, target: 'did:key:zX' }),
    ]
    expect(built.map((signed) => signed.event.t)).toEqual(['ren', 'rmv', 'rev'])
    for (const signed of built) {
      expect('by' in signed.event).toBe(false)
      expect(isEpochEventShape(signed)).toBe(true)
      expect(await verifyEpochSignature({ signed, signer: { rootKeys: head.keys } })).toBe(true)
    }
  })

  test('a member renew and remove name their target incarnation and their signer', async () => {
    const parents = [head.epoch]
    const ren = await createRenew({ signer: memberSigner, did, head, parents, add: 'B', lease: 5 })
    const rmv = await createRemove({ signer: memberSigner, did, head, parents, add: 'B' })
    expect(ren.event).toMatchObject({ t: 'ren', add: 'B', lease: 5, by: 'A' })
    expect(rmv.event).toMatchObject({ t: 'rmv', add: 'B', by: 'A' })
    expect(
      await verifyEpochSignature({
        signed: ren,
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(true)
    expect(
      await verifyEpochSignature({
        signed: rmv,
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(true)
  })

  test('parents are written sorted and deduplicated', async () => {
    const add = await createAdd({
      seed,
      profile,
      did,
      head,
      parents: ['zc', 'za', 'zc', 'zb', 'za'],
      member,
    })
    expect(add.event.p).toEqual(['za', 'zb', 'zc'])
  })

  test('builders refuse parents the shape guard would refuse', async () => {
    await expect(
      async () => await createAdd({ seed, profile, did, head, parents: [], member }),
    ).rejects.toThrow(/at least one parent/)
    const many = Array.from({ length: MAX_EVENT_PARENTS + 1 }, (_, i) => `z${i}`)
    await expect(
      async () => await createAdd({ seed, profile, did, head, parents: many, member }),
    ).rejects.toThrow(/parent/)
    const repeated = Array.from({ length: MAX_EVENT_PARENTS + 1 }, () => head.epoch)
    expect(
      (await createAdd({ seed, profile, did, head, parents: repeated, member })).event.p,
    ).toEqual([head.epoch])
  })

  test('builders refuse a non-integer lease rather than emit an unfoldable event', async () => {
    await expect(async () => {
      return await createAdd({
        seed,
        profile,
        did,
        head,
        parents: [head.epoch],
        member: { ...member, lease: 1.5 },
      })
    }).rejects.toThrow()
    await expect(async () => {
      return await createRenew({
        signer: memberSigner,
        did,
        head,
        parents: [head.epoch],
        add: 'B',
        lease: -1,
      })
    }).rejects.toThrow()
  })
})

describe('isEpochEventShape()', async () => {
  const add = await createAdd({ seed, profile, did, head, parents: [head.epoch], member })

  test('accepts a valid add', () => {
    expect(isEpochEventShape(add)).toBe(true)
  })

  test.each<[string, (event: Record<string, unknown>) => void]>([
    ['no parents', (event) => (event.p = [])],
    ['duplicate parents', (event) => (event.p = [head.epoch, head.epoch])],
    [
      'more than MAX_EVENT_PARENTS',
      (event) => (event.p = Array.from({ length: MAX_EVENT_PARENTS + 1 }, (_, i) => `z${i}`)),
    ],
    ['a non-string parent', (event) => (event.p = [head.epoch, 7])],
    ['a non-array parent list', (event) => (event.p = head.epoch)],
    ['an oversized body', (event) => (event.did = `did:key:z${'a'.repeat(MAX_EVENT_BYTES)}`)],
    ['a missing crit', (event) => delete event.crit],
    ['crit false', (event) => (event.crit = false)],
    ['a missing version', (event) => delete event.v],
    ['another version', (event) => (event.v = 2)],
    ['an unknown type', (event) => (event.t = 'icp')],
    ['a non-string identifier', (event) => (event.i = 1)],
    ['a fractional generation', (event) => (event.g = 0.5)],
    ['a negative generation', (event) => (event.g = -1)],
    ['a missing epoch', (event) => delete event.e],
    ['a non-string signer reference', (event) => (event.by = 1)],
    ['a missing member DID', (event) => delete event.did],
    ['a non-string member key', (event) => (event.key = 1)],
    ['a missing lease', (event) => delete event.lease],
    ['a fractional lease', (event) => (event.lease = 1.5)],
    ['a string lease', (event) => (event.lease = '1800000000')],
    ['a non-finite lease', (event) => (event.lease = Number.POSITIVE_INFINITY)],
  ])('refuses %s', (_, mutate) => {
    expect(isEpochEventShape(withEvent(add, mutate))).toBe(false)
  })

  test('refuses a body exactly one byte past the limit and accepts one at it', () => {
    const base = new TextEncoder().encode(JSON.stringify(add.event)).length
    const fill = (extra: number) => {
      return withEvent(add, (event) => (event.did = `${add.event.did}${'a'.repeat(extra)}`))
    }
    expect(isEpochEventShape(fill(MAX_EVENT_BYTES - base))).toBe(true)
    expect(isEpochEventShape(fill(MAX_EVENT_BYTES - base + 1))).toBe(false)
  })

  test('refuses per-type fields missing from the other types', async () => {
    const root = { root: { seed, profile } }
    const parents = [head.epoch]
    const ren = await createRenew({ signer: root, did, head, parents, add: 'A', lease: 5 })
    const rmv = await createRemove({ signer: root, did, head, parents, add: 'A' })
    const rev = await createRevoke({ signer: root, did, head, parents, target: 'did:key:zX' })
    const strip = (signed: SignedEvent<EpochEvent>, field: string) => {
      const event: Record<string, unknown> = { ...signed.event }
      delete event[field]
      return { ...signed, event }
    }
    expect(isEpochEventShape(strip(ren, 'add'))).toBe(false)
    expect(isEpochEventShape(strip(ren, 'lease'))).toBe(false)
    expect(isEpochEventShape(strip(rmv, 'add'))).toBe(false)
    expect(isEpochEventShape(strip(rev, 'x'))).toBe(false)
  })

  test('refuses an oversized parent or signature list without walking it', () => {
    let walked = false
    const trap = (length: number) => {
      return new Proxy(
        Array.from({ length }, () => 'z'),
        {
          get(target, key, receiver) {
            if (key !== 'length') walked = true
            return Reflect.get(target, key, receiver)
          },
        },
      )
    }
    expect(isEpochEventShape(withEvent(add, (event) => (event.p = trap(1_000_000))))).toBe(false)
    expect(isEpochEventShape({ ...add, sigs: trap(1_000_000) })).toBe(false)
    expect(walked).toBe(false)
    expect(isEpochEventShape({ ...add, sigs: Array(MAX_EVENT_SIGNATURES + 1).fill('s') })).toBe(
      false,
    )
  })

  test('refuses a malformed envelope', () => {
    expect(isEpochEventShape(null)).toBe(false)
    expect(isEpochEventShape({ event: add.event })).toBe(false)
    expect(isEpochEventShape({ ...add, sigs: [] })).toBe(false)
    expect(isEpochEventShape({ ...add, sigs: [1] })).toBe(false)
    expect(isEpochEventShape({ ...add, recoveryKey: m.key })).toBe(false)
    expect(isEpochEventShape({ ...add, event: [] })).toBe(false)
  })

  test('refuses a body the canonicalizer cannot encode', () => {
    expect(isEpochEventShape(withEvent(add, (event) => (event.extra = Number.NaN)))).toBe(false)
  })
})

describe('verifyEpochSignature()', async () => {
  const add = await createAdd({ seed, profile, did, head, parents: [head.epoch], member })
  const rev = await createRevoke({
    signer: memberSigner,
    did,
    head,
    parents: [head.epoch],
    target: 'did:key:zX',
  })

  test('a root event does not verify under a member key, nor a member event under the root', async () => {
    expect(
      await verifyEpochSignature({
        signed: add,
        signer: {
          memberAuthorityKey: { ...decodeKey(head.keys[0] ?? ''), alg: 'ML-DSA-65-Ed25519' },
        },
      }),
    ).toBe(false)
    expect(await verifyEpochSignature({ signed: rev, signer: { rootKeys: [m.key] } })).toBe(false)
  })

  test('a member event must carry exactly one signature', async () => {
    const [sig] = rev.sigs
    expect(sig).toBeDefined()
    expect(
      await verifyEpochSignature({
        signed: { ...rev, sigs: [] },
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(false)
    expect(
      await verifyEpochSignature({
        signed: { ...rev, sigs: [sig ?? '', sig ?? ''] },
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(false)
  })

  test('an oversized signature list fails before any is checked', async () => {
    const [sig] = add.sigs
    const many = Array.from({ length: MAX_EVENT_SIGNATURES + 1 }, () => sig ?? '')
    expect(
      await verifyEpochSignature({
        signed: { ...add, sigs: many },
        signer: { rootKeys: head.keys },
      }),
    ).toBe(false)
    expect(
      await verifyEpochSignature({
        signed: { ...rev, sigs: many },
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(false)
  })

  test('a root event is n-of-n over the root keys', async () => {
    expect(
      await verifyEpochSignature({ signed: add, signer: { rootKeys: [...head.keys, m.key] } }),
    ).toBe(false)
    expect(await verifyEpochSignature({ signed: add, signer: { rootKeys: [] } })).toBe(false)
  })

  test('a signature does not survive any change to the body', async () => {
    const moved = { ...add, event: { ...add.event, lease: add.event.lease + 1 } }
    expect(await verifyEpochSignature({ signed: moved, signer: { rootKeys: head.keys } })).toBe(
      false,
    )
    const reparented = { ...rev, event: { ...rev.event, p: [digestOf('elsewhere')] } }
    expect(
      await verifyEpochSignature({
        signed: reparented,
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(false)
  })

  test('is total on a body the canonicalizer cannot encode', async () => {
    const broken = { ...add, event: { ...add.event, lease: Number.NaN } }
    expect(await verifyEpochSignature({ signed: broken, signer: { rootKeys: head.keys } })).toBe(
      false,
    )
    expect(
      await verifyEpochSignature({
        signed: broken,
        signer: {
          memberAuthorityKey: memberAuthorityKey(m.did),
        },
      }),
    ).toBe(false)
  })
})
