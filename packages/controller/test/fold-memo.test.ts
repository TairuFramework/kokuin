import type { DIDMethodResolver } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { beforeEach, describe, expect, test, vi } from 'vitest'

import type * as canonicalModule from '../src/canonical.js'
import * as canonical from '../src/canonical.js'
import { digestOf } from '../src/canonical.js'
import { createRevoke, type EpochEvent } from '../src/epoch-events.js'
import {
  createInception,
  createRotate,
  didFromInception,
  type EventCommon,
  type MemberEntry,
  type SignedEvent,
} from '../src/events.js'
import { foldLog, type KeyState } from '../src/fold.js'
import { clearFoldMemo } from '../src/fold-memo.js'
import type * as historyModule from '../src/history.js'
import * as history from '../src/history.js'
import { createMemoryLogStore, LOG_NOT_AUTHORITATIVE } from '../src/history.js'
import { encodeKey } from '../src/keys.js'
import {
  type ControllerLog,
  type DigestedControllerLog,
  digestControllerLog,
  MALFORMED_LOG,
} from '../src/log.js'
import type * as logSnapshotModule from '../src/log-snapshot.js'
import * as logSnapshot from '../src/log-snapshot.js'
import { createControllerResolver, createControllerResolverWithin } from '../src/resolver.js'
import { EPOCH_SATURATED } from '../src/state-resolver.js'

// In a file of its own because `vi.mock` replaces the module for every test in the file: the fold is
// wrapped, not changed, so each test can count how often it actually ran.
vi.mock('../src/history.js', async (importOriginal) => {
  const actual = await importOriginal<typeof historyModule>()
  return { ...actual, authoritativeLogWithin: vi.fn(actual.authoritativeLogWithin) }
})

// Wrapped the same way, to count the log hashing and copying a memo hit is meant to skip. Hashing
// is observed at `digestOf`, the entry point every other module calls: its own call to
// `canonicalBytes` stays inside `canonical.js` and never passes through a mock.
vi.mock('../src/canonical.js', async (importOriginal) => {
  const actual = await importOriginal<typeof canonicalModule>()
  return { ...actual, digestOf: vi.fn(actual.digestOf) }
})
vi.mock('../src/log-snapshot.js', async (importOriginal) => {
  const actual = await importOriginal<typeof logSnapshotModule>()
  return { ...actual, snapshotLog: vi.fn(actual.snapshotLog) }
})

const folds = vi.mocked(history.authoritativeLogWithin)
const hashes = vi.mocked(canonical.digestOf)
const snapshots = vi.mocked(logSnapshot.snapshotLog)

const seed = new Uint8Array(32).fill(7)
const profile = 0
const icp = await createInception({ seed, profile })
const did = didFromInception(icp.event)

const memberPrivateKey = new Uint8Array(32).fill(23)
const memberKey = encodeKey({ publicKey: ed25519.getPublicKey(memberPrivateKey), alg: 'EdDSA' })
const member: MemberEntry = {
  did: `did:key:${memberKey}`,
  key: memberKey,
  add: digestOf('the add that admitted the member'),
  lease: 1_900_000_000,
}

async function settle(prior: EventCommon, deny: Array<string> = []): Promise<SignedEvent> {
  return await createRotate({ seed, profile, did, prior, snapshot: { members: [member], deny } })
}

const rot = await settle(icp.event)
const chain = [icp, rot]
const folded = await foldLog({ did, input: { chain, events: [] } })
if (!folded.ok) throw new Error(`fixture does not fold: ${folded.reason}`)
const head: KeyState = folded.head

async function revoke(target: string): Promise<SignedEvent<EpochEvent>> {
  return await createRevoke({
    signer: { root: { seed, profile } },
    did,
    head,
    parents: [head.epoch],
    target,
  })
}

const revA = await revoke('did:key:zA')
const revB = await revoke('did:key:zB')

/** A fresh copy each call, as a store hands back: the memo must key on content, not identity. */
function copy(log: ControllerLog): ControllerLog {
  return structuredClone(log)
}

/** The deny set, which this package's resolver always implements. */
async function denied(resolver: DIDMethodResolver): Promise<ReadonlySet<string>> {
  if (resolver.resolveDenySet === undefined) throw new Error('no resolveDenySet')
  return await resolver.resolveDenySet(did)
}

beforeEach(() => {
  clearFoldMemo()
  folds.mockClear()
})

/** Forget every hash and copy counted so far, so the next resolution's own can be asserted. */
function clearWork(): void {
  hashes.mockClear()
  snapshots.mockClear()
}

describe('the fold memo', () => {
  test('an unchanged log is folded once, across resolver instances', async () => {
    const log: ControllerLog = { chain, events: [revA] }
    const first = createControllerResolver({ loadLog: async () => copy(log) })
    const deniedFirst = await denied(first)
    // A resolver per resolution, as kubun's engine builds them: still one fold.
    const second = createControllerResolver({ loadLog: async () => copy(log) })
    const deniedSecond = await denied(second)
    await second.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)
    expect(deniedFirst.has('did:key:zA')).toBe(true)
    expect([...deniedSecond]).toEqual([...deniedFirst])
  })

  test('a log that gains a revoke is folded again, and the revoke is observed', async () => {
    let log: ControllerLog = { chain, events: [] }
    const resolver = createControllerResolver({ loadLog: async () => copy(log) })
    expect((await denied(resolver)).has('did:key:zB')).toBe(false)
    expect((await denied(resolver)).has('did:key:zB')).toBe(false)
    expect(folds).toHaveBeenCalledTimes(1)
    log = { chain, events: [revB] }
    expect((await denied(resolver)).has('did:key:zB')).toBe(true)
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a log carrying a capability-authorised event is never memoized', async () => {
    // Its signature no longer matches once `cap` is added, so the fold rejects the event and still
    // answers; what matters is that the answer is never kept.
    const withCap = { ...revB, event: { ...revB.event, cap: 'a capability' } }
    const log = { chain, events: [revA, withCap] } as unknown as ControllerLog
    const resolver = createControllerResolver({ loadLog: async () => copy(log) })
    await denied(resolver)
    await denied(resolver)
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a memoized prefix is still refused once a longer log was accepted', async () => {
    const prefix: ControllerLog = { chain, events: [] }
    const longer: ControllerLog = {
      chain: [icp, rot, await settle(rot.event, ['did:key:zLater'])],
      events: [],
    }

    // Memoize the prefix's fold against no memory.
    const plain = createControllerResolver({ loadLog: async () => copy(prefix) })
    await plain.resolve({ did, header: {} })
    await plain.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)

    let served = prefix
    const resolver = createControllerResolver({
      loadLog: async () => copy(served),
      history: createMemoryLogStore(),
    })
    // First encounter: nothing seen, so the memoized fold answers.
    await resolver.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)
    served = longer
    expect((await denied(resolver)).has('did:key:zLater')).toBe(true)
    // The prefix again: the memo holds a fold of it, but not against the longer log now seen.
    served = prefix
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
  })

  test('a memoized presentation withholding a seen revoke still answers with the revoke', async () => {
    const withheld: ControllerLog = { chain, events: [] }
    await createControllerResolver({ loadLog: async () => copy(withheld) }).resolve({
      did,
      header: {},
    })

    let served: ControllerLog = { chain, events: [revA] }
    const resolver = createControllerResolver({
      loadLog: async () => copy(served),
      history: createMemoryLogStore(),
    })
    expect((await denied(resolver)).has('did:key:zA')).toBe(true)
    served = withheld
    expect((await denied(resolver)).has('did:key:zA')).toBe(true)
    expect((await denied(resolver)).has('did:key:zA')).toBe(true)
  })

  test('the store still skips its write when a memoized fold learned nothing new', async () => {
    const log: ControllerLog = { chain, events: [revA] }
    const store = createMemoryLogStore()
    const writes: Array<boolean> = []
    const resolver = createControllerResolver({
      loadLog: async () => copy(log),
      history: {
        get: (key) => store.get(key),
        merge: ({ did: key, update }) => {
          return store.merge({
            did: key,
            update: async (current) => {
              const next = await update(current)
              writes.push(next !== current)
              return next
            },
          })
        },
      },
    })
    await resolver.resolve({ did, header: {} })
    await resolver.resolve({ did, header: {} })
    await resolver.resolve({ did, header: {} })
    expect(writes).toEqual([true, false, false])
    // The first against no memory, the second against the log it stored; the third is a hit.
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('lowered epoch limits never share an entry with the default fold', async () => {
    const log: ControllerLog = { chain, events: [revA, revB] }
    const plain = createControllerResolver({ loadLog: async () => copy(log) })
    expect((await denied(plain)).has('did:key:zB')).toBe(true)
    const lowered = createControllerResolverWithin(
      { loadLog: async () => copy(log) },
      { MAX_EPOCH_EVENTS: 1 },
    )
    await expect(lowered.resolve({ did, header: {} })).rejects.toThrow(EPOCH_SATURATED)
    await expect(lowered.resolve({ did, header: {} })).rejects.toThrow(EPOCH_SATURATED)
    expect(folds).toHaveBeenCalledTimes(3)
    // And the default entry is untouched by the lowered folds.
    await plain.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(3)
  })

  test('a refusal is never memoized', async () => {
    const forged = { ...revA, sigs: ['AA'] }
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, { ...rot, sigs: ['AA'] }], events: [forged] }),
    })
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow()
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow()
    expect(folds).toHaveBeenCalledTimes(2)
  })
})

describe('the fold memo with a supplied digest', () => {
  test('a supplied digest answers a repeat resolution without canonicalising or copying the log', async () => {
    const log: ControllerLog = { chain, events: [revA] }

    // The undigested path, folded for real, to compare against.
    const plain = createControllerResolver({ loadLog: async () => copy(log) })
    const plainDoc = await plain.resolve({ did, header: {} })
    const plainDenied = await denied(plain)
    // Its hits still hash and copy the log, so the counters below are able to see that work.
    clearWork()
    await plain.resolve({ did, header: {} })
    expect(hashes).toHaveBeenCalled()
    expect(snapshots).toHaveBeenCalled()

    clearFoldMemo()
    folds.mockClear()
    const digested = digestControllerLog(copy(log))
    const resolver = createControllerResolver({ loadLog: async () => digested })
    const firstDoc = await resolver.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)

    clearWork()
    const secondDoc = await resolver.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)
    expect(hashes).not.toHaveBeenCalled()
    expect(snapshots).not.toHaveBeenCalled()

    expect(firstDoc).toEqual(plainDoc)
    expect(secondDoc).toEqual(plainDoc)
    expect([...(await denied(resolver))]).toEqual([...plainDenied])
    expect(folds).toHaveBeenCalledTimes(1)
  })

  test('a supplied digest is ignored for a log carrying a cap event', async () => {
    // Held apart so the extra field is not an excess property of the typed event.
    const capped = { ...revB.event, cap: 'a capability' }
    const withCap: SignedEvent<EpochEvent> = { ...revB, event: capped }
    const log: ControllerLog = { chain, events: [revA, withCap] }
    const digested = digestControllerLog(log)
    const resolver = createControllerResolver({ loadLog: async () => digested })
    await denied(resolver)
    await denied(resolver)
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a supplied digest is ignored under lowered limits', async () => {
    const digested = digestControllerLog({ chain, events: [revA, revB] })
    const lowered = createControllerResolverWithin(
      { loadLog: async () => digested },
      { MAX_EPOCH_EVENTS: 1 },
    )
    await expect(lowered.resolve({ did, header: {} })).rejects.toThrow(EPOCH_SATURATED)
    await expect(lowered.resolve({ did, header: {} })).rejects.toThrow(EPOCH_SATURATED)
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a truncated log is refused with a supplied digest', async () => {
    const prefix = digestControllerLog({ chain, events: [] })
    const longer = digestControllerLog({
      chain: [icp, rot, await settle(rot.event, ['did:key:zLater'])],
      events: [],
    })

    // Memoize the prefix's fold against no memory, under its supplied digest.
    const plain = createControllerResolver({ loadLog: async () => prefix })
    await plain.resolve({ did, header: {} })
    await plain.resolve({ did, header: {} })
    expect(folds).toHaveBeenCalledTimes(1)

    let served = prefix
    const resolver = createControllerResolver({
      loadLog: async () => served,
      history: createMemoryLogStore(),
    })
    await resolver.resolve({ did, header: {} })
    served = longer
    expect((await denied(resolver)).has('did:key:zLater')).toBe(true)
    served = prefix
    const before = folds.mock.calls.length
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    // Folded and refused each time, never answered from the prefix's memoized fold.
    expect(folds).toHaveBeenCalledTimes(before + 2)
  })

  test('a supplied digest that does not match the log is refused and never memoized', async () => {
    const log: ControllerLog = { chain, events: [revA] }
    const other = digestControllerLog({ chain, events: [revB] })
    const mismatched = createControllerResolver({
      loadLog: async () => ({ log, digest: other.digest }),
    })
    await expect(mismatched.resolve({ did, header: {} })).rejects.toThrow(
      'supplied log digest does not match the log',
    )
    await expect(mismatched.resolve({ did, header: {} })).rejects.toThrow(
      'supplied log digest does not match the log',
    )
    expect(folds).not.toHaveBeenCalled()
    // Nothing was kept under that digest: the log it does name is folded on first use.
    const named = createControllerResolver({ loadLog: async () => other })
    expect((await denied(named)).has('did:key:zB')).toBe(true)
    expect(folds).toHaveBeenCalledTimes(1)
  })

  test('a wrapper whose log is not an object is refused as a malformed bare log', async () => {
    const wrapped: DigestedControllerLog = digestControllerLog({ chain, events: [] })
    // A loader answering outside its type, as untyped code can: `log` is null at runtime.
    Reflect.set(wrapped, 'log', null)
    const resolver = createControllerResolver({ loadLog: async () => wrapped })
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow(MALFORMED_LOG)
  })

  test('a refusal is not remembered with a supplied digest', async () => {
    const forged = { ...revA, sigs: ['AA'] }
    const digested = digestControllerLog({
      chain: [icp, { ...rot, sigs: ['AA'] }],
      events: [forged],
    })
    const resolver = createControllerResolver({ loadLog: async () => digested })
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow()
    await expect(resolver.resolve({ did, header: {} })).rejects.toThrow()
    expect(folds).toHaveBeenCalledTimes(2)
  })
})
