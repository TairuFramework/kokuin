import { serialize } from 'node:v8'
import { nobleCrypto } from '@kokuin/crypto'
import type { DIDMethodResolver } from '@kokuin/token'
import { encodePublicKey, normalizeDID } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { beforeEach, describe, expect, test, vi } from 'vitest'

import type * as canonicalModule from '../src/canonical.js'
import * as canonical from '../src/canonical.js'
import { digestOf } from '../src/canonical.js'
import { foldEpoch } from '../src/epoch.js'
import { createRevoke, type EpochEvent } from '../src/epoch-events.js'
import {
  createInception,
  createRotate,
  didFromInception,
  type EventCommon,
  keyTarget,
  type MemberEntry,
  type SignedEvent,
} from '../src/events.js'
import { foldLog, type KeyState } from '../src/fold.js'
import { clearFoldMemo } from '../src/fold-memo.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import type * as historyModule from '../src/history.js'
import * as history from '../src/history.js'
import { createMemoryLogStore, LOG_NOT_AUTHORITATIVE } from '../src/history.js'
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
import { chainHead } from './chain-head.js'
import { memberDID } from './member-fixture.js'

vi.mock('../src/history.js', async (importOriginal) => {
  const actual = await importOriginal<typeof historyModule>()
  return { ...actual, authoritativeLogWithin: vi.fn(actual.authoritativeLogWithin) }
})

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
const memberKey = encodePublicKey({
  publicKey: ed25519.getPublicKey(memberPrivateKey),
  alg: 'EdDSA',
})
const member: MemberEntry = {
  did: memberDID(memberKey),
  key: memberKey,
  add: digestOf('the add that admitted the member'),
  lease: 1_900_000_000,
}

async function settle(prior: EventCommon, deny: Array<string> = []): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile,
    did,
    prior,
    state: prior === icp.event ? await chainHead(did, [icp]) : head,
    snapshot: { members: [member], deny },
  })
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

function copy(log: ControllerLog): ControllerLog {
  return structuredClone(log)
}

async function denied(resolver: DIDMethodResolver): Promise<ReadonlySet<string>> {
  if (resolver.resolveDenySet === undefined) throw new Error('no resolveDenySet')
  return await resolver.resolveDenySet(did)
}

beforeEach(() => {
  clearFoldMemo()
  folds.mockClear()
})

function clearWork(): void {
  hashes.mockClear()
  snapshots.mockClear()
}

describe('the fold memo', () => {
  test('an unchanged log is folded once, across resolver instances', async () => {
    const log: ControllerLog = { chain, events: [revA] }
    const first = createControllerResolver({ loadLog: async () => copy(log) })
    const deniedFirst = await denied(first)
    const second = createControllerResolver({ loadLog: async () => copy(log) })
    const deniedSecond = await denied(second)
    await second.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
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

  test('a log carrying an unknown capability field is refused before memoization', async () => {
    const withCap = { ...revB, event: { ...revB.event, cap: 'a capability' } }
    const log = { chain, events: [revA, withCap] } as unknown as ControllerLog
    const resolver = createControllerResolver({ loadLog: async () => copy(log) })
    await expect(denied(resolver)).rejects.toThrow('malformed log at event 0')
    await expect(denied(resolver)).rejects.toThrow('malformed log at event 0')
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a memoized prefix is still refused once a longer log was accepted', async () => {
    const prefix: ControllerLog = { chain, events: [] }
    const longer: ControllerLog = {
      chain: [icp, rot, await settle(rot.event, ['did:key:zLater'])],
      events: [],
    }

    const plain = createControllerResolver({ loadLog: async () => copy(prefix) })
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(1)

    let served = prefix
    const resolver = createControllerResolver({
      loadLog: async () => copy(served),
      history: createMemoryLogStore(),
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(1)
    served = longer
    expect((await denied(resolver)).has('did:key:zLater')).toBe(true)
    served = prefix
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
  })

  test('a memoized presentation withholding a seen revoke still answers with the revoke', async () => {
    const withheld: ControllerLog = { chain, events: [] }
    await createControllerResolver({ loadLog: async () => copy(withheld) }).resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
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
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(writes).toEqual([true, false, false])
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('lowered epoch limits never share an entry with the default fold', async () => {
    const log: ControllerLog = { chain, events: [revA, revB] }
    const plain = createControllerResolver({ loadLog: async () => copy(log) })
    expect((await denied(plain)).has('did:key:zB')).toBe(true)
    const lowered = createControllerResolverWithin({
      options: { loadLog: async () => copy(log) },
      limits: { MAX_EPOCH_EVENTS: 1 },
    })
    await expect(
      lowered.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(EPOCH_SATURATED)
    await expect(
      lowered.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(EPOCH_SATURATED)
    expect(folds).toHaveBeenCalledTimes(3)
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(3)
  })

  test('a refusal is never memoized', async () => {
    const forged = { ...revA, sigs: ['AA'] }
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, { ...rot, sigs: ['AA'] }], events: [forged] }),
    })
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow()
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow()
    expect(folds).toHaveBeenCalledTimes(2)
  })
})

describe('the fold memo with a supplied digest', () => {
  test('a supplied digest answers a repeat resolution without canonicalising or copying the log', async () => {
    const log: ControllerLog = { chain, events: [revA] }

    const plain = createControllerResolver({ loadLog: async () => copy(log) })
    const plainDoc = await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    const plainDenied = await denied(plain)
    clearWork()
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(hashes).toHaveBeenCalled()
    expect(snapshots).toHaveBeenCalled()

    clearFoldMemo()
    folds.mockClear()
    const digested = digestControllerLog(copy(log))
    const resolver = createControllerResolver({ loadLog: async () => digested })
    const firstDoc = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(1)

    clearWork()
    const secondDoc = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(1)
    expect(hashes.mock.calls.every(([value]) => typeof value === 'string')).toBe(true)
    expect(snapshots).not.toHaveBeenCalled()

    expect(firstDoc).toEqual(plainDoc)
    expect(secondDoc).toEqual(plainDoc)
    expect([...(await denied(resolver))]).toEqual([...plainDenied])
    expect(folds).toHaveBeenCalledTimes(1)
  })

  test('a supplied digest cannot admit a log carrying an unknown cap field', async () => {
    const capped = { ...revB.event, cap: 'a capability' }
    const withCap: SignedEvent<EpochEvent> = { ...revB, event: capped }
    const log: ControllerLog = { chain, events: [revA, withCap] }
    const digested = digestControllerLog(log)
    const resolver = createControllerResolver({ loadLog: async () => digested })
    await expect(denied(resolver)).rejects.toThrow('malformed log at event 0')
    await expect(denied(resolver)).rejects.toThrow('malformed log at event 0')
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a supplied digest is ignored under lowered limits', async () => {
    const digested = digestControllerLog({ chain, events: [revA, revB] })
    const lowered = createControllerResolverWithin({
      options: { loadLog: async () => digested },
      limits: { MAX_EPOCH_EVENTS: 1 },
    })
    await expect(
      lowered.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(EPOCH_SATURATED)
    await expect(
      lowered.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(EPOCH_SATURATED)
    expect(folds).toHaveBeenCalledTimes(2)
  })

  test('a truncated log is refused with a supplied digest', async () => {
    const prefix = digestControllerLog({ chain, events: [] })
    const longer = digestControllerLog({
      chain: [icp, rot, await settle(rot.event, ['did:key:zLater'])],
      events: [],
    })

    const plain = createControllerResolver({ loadLog: async () => prefix })
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    await plain.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    expect(folds).toHaveBeenCalledTimes(1)

    let served = prefix
    const resolver = createControllerResolver({
      loadLog: async () => served,
      history: createMemoryLogStore(),
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    served = longer
    expect((await denied(resolver)).has('did:key:zLater')).toBe(true)
    served = prefix
    const before = folds.mock.calls.length
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
    expect(folds).toHaveBeenCalledTimes(before + 2)
  })

  test('a supplied digest that does not match the log is refused and never memoized', async () => {
    const log: ControllerLog = { chain, events: [revA] }
    const other = digestControllerLog({ chain, events: [revB] })
    const mismatched = createControllerResolver({
      loadLog: async () => ({ log, digest: other.digest }),
    })
    await expect(
      mismatched.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow('supplied log digest does not match the log')
    await expect(
      mismatched.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow('supplied log digest does not match the log')
    expect(folds).not.toHaveBeenCalled()
    const named = createControllerResolver({ loadLog: async () => other })
    expect((await denied(named)).has('did:key:zB')).toBe(true)
    expect(folds).toHaveBeenCalledTimes(1)
  })

  test('a wrapper whose log is not an object is refused as a malformed bare log', async () => {
    const wrapped: DigestedControllerLog = digestControllerLog({ chain, events: [] })
    Reflect.set(wrapped, 'log', null)
    const resolver = createControllerResolver({ loadLog: async () => wrapped })
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(MALFORMED_LOG)
  })

  test('a refusal is not remembered with a supplied digest', async () => {
    const forged = { ...revA, sigs: ['AA'] }
    const digested = digestControllerLog({
      chain: [icp, { ...rot, sigs: ['AA'] }],
      events: [forged],
    })
    const resolver = createControllerResolver({ loadLog: async () => digested })
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow()
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow()
    expect(folds).toHaveBeenCalledTimes(2)
  })
})

test('an epoch fold with members is served from its cache', async () => {
  const verifyBatch = vi.fn(nobleCrypto.verifyBatch)
  const crypto = { ...nobleCrypto, verifyBatch }
  const foldScope = new ControllerFoldScope()
  const result = await foldLog({ did, input: { chain, events: [] }, crypto, foldScope })
  if (!result.ok) throw new Error(result.reason)
  const params = { did, chainStates: result.states, events: [revA], crypto, foldScope }
  verifyBatch.mockClear()
  const first = await foldEpoch(params)
  if (!first.ok) throw new Error(first.reason)
  expect(first.head.deny.has('did:key:zA')).toBe(true)
  expect(verifyBatch).toHaveBeenCalled()
  expect(hashes).toHaveBeenCalledWith(revA.event)

  verifyBatch.mockClear()
  hashes.mockClear()
  expect(await foldEpoch(params)).toEqual(first)
  expect(verifyBatch).not.toHaveBeenCalled()
  expect(hashes).not.toHaveBeenCalledWith(revA.event)
})

test('states from separate folds never share a documents map', async () => {
  const params = { did, input: { chain, events: [] }, foldScope: new ControllerFoldScope() }
  const first = await foldLog(params)
  const second = await foldLog(params)
  if (!first.ok) throw new Error(first.reason)
  if (!second.ok) throw new Error(second.reason)
  expect(second.states).toHaveLength(chain.length)
  for (const [index, state] of first.states.entries()) {
    const documents = second.states[index]?.documents
    expect(documents).toEqual(state.documents)
    expect(documents).not.toBe(state.documents)
  }
})

test('the epoch key distinguishes a changed agreement prefix', async () => {
  const scope = new ControllerFoldScope()
  const result = await scope.fold({ did, input: { chain, events: [] } })
  if (!result.ok) throw new Error(result.reason)
  const params = { did, chainStates: result.states, events: [] }
  expect((await scope.epoch(params)).ok).toBe(true)
  const history = result.states.at(-1)?.agreementHistory
  const record = history?.[0]
  if (!history || !record) throw new Error('Missing agreement')
  history[0] = { ...record, keySeq: record.keySeq + 1 }
  const epoch = await scope.epoch(params)
  if (!epoch.ok) throw new Error(epoch.reason)
  expect(epoch.head.agreementHistory).toEqual(history)
})

test('a caller cannot poison the epoch cache with a changed document', async () => {
  const scope = new ControllerFoldScope()
  const params = { did, input: { chain, events: [] } }
  const first = await scope.fold(params)
  if (!first.ok) throw new Error(first.reason)
  const short = normalizeDID(member.did)
  const document = first.states.at(-1)?.documents.get(short)
  expect(first.head.documents.get(short)).toBe(document)
  if (!document) throw new Error('Missing document')
  document.did = memberDID(
    encodePublicKey({
      publicKey: ed25519.getPublicKey(new Uint8Array(32).fill(44)),
      alg: 'EdDSA',
    }),
  )
  expect((await scope.epoch({ did, chainStates: first.states, events: [] })).ok).toBe(false)
  const second = await scope.fold(params)
  if (!second.ok) throw new Error(second.reason)
  expect(second.head.documents.get(short)?.did).toBe(member.did)
  const epoch = await scope.epoch({ did, chainStates: second.states, events: [] })
  if (!epoch.ok) throw new Error(epoch.reason)
  expect(epoch.head.documents.get(short)?.did).toBe(member.did)
})

test('fold serialization and epoch key work grow with changing membership history', async () => {
  const chain: Array<SignedEvent> = [icp]
  const scope = new ControllerFoldScope()
  async function measure() {
    const result = await scope.fold({ did, input: { chain, events: [] } })
    if (!result.ok) throw new Error(result.reason)
    hashes.mockClear()
    const epoch = await scope.epoch({ did, chainStates: result.states, events: [] })
    expect(epoch.ok).toBe(true)
    const keys = hashes.mock.calls.filter(
      ([value]) => typeof value === 'object' && value !== null && 'chainStates' in value,
    )
    expect(keys).toHaveLength(1)
    return {
      bytes: serialize(result).length,
      characters: JSON.stringify(keys[0]?.[0]).length,
    }
  }
  async function extend(length: number) {
    while (chain.length <= length) {
      const prior = chain.at(-1)
      if (!prior) throw new Error('Missing prior')
      const key = encodePublicKey({
        publicKey: ed25519.getPublicKey(new Uint8Array(32).fill(chain.length + 50)),
        alg: 'EdDSA',
      })
      const entry = { ...member, key, did: memberDID(key), add: digestOf(key) }
      chain.push(
        await createRotate({
          seed,
          profile,
          did,
          prior: prior.event,
          state: await chainHead(did, chain),
          snapshot: { members: [entry], deny: [] },
        }),
      )
    }
    return measure()
  }
  const short = await extend(4)
  const long = await extend(12)
  expect.soft(long.bytes).toBeLessThan(3.5 * short.bytes)
  expect(long.characters).toBeLessThan(3.5 * short.characters)
})
