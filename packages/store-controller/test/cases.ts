import { readFileSync } from 'node:fs'
import type { Adapter } from '@hozon/adapter'
import { HozonDB, type Kysely, type StoreProvider, sql, withKeyLock } from '@hozon/db'
import {
  authoritativeLog,
  type ControllerLog,
  createAdd,
  createControllerResolver,
  createInception,
  createRotate,
  decodeKey,
  didFromInception,
  type EpochEvent,
  foldLog,
  keyTarget,
  LOG_FORKED,
  LOG_NOT_AUTHORITATIVE,
  type SignedEvent,
} from '@kokuin/controller'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'

import {
  type ControllerStoreAPI,
  type ControllerStoreTables,
  controllerStoreDefinition,
  getControllerStore,
  protectControllerLog,
  UnreadableControllerLogError,
} from '../src/index.js'

type BuildAddParams = { did: string; log: Array<SignedEvent>; logSeed: Uint8Array; name: string }

export type StoreHarness = {
  name: string
  createAdapter(): Promise<Adapter>
  reopen(): Promise<Adapter>
  cleanup(): Promise<void>
}

const seed = new Uint8Array(32).fill(1)

async function buildRotatedLog(logSeed: Uint8Array = seed) {
  const icp = await createInception({ seed: logSeed, profile: 0 })
  const did = didFromInception(icp.event)
  const rot = await createRotate({
    seed: logSeed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  const headKeyEncoded = rot.event.k[0]
  const inceptionKeyEncoded = icp.event.k[0]
  if (headKeyEncoded == null || inceptionKeyEncoded == null) {
    throw new Error('expected inception and rotate keys')
  }
  return {
    did,
    log: [icp, rot] as Array<SignedEvent>,
    headKey: decodeKey(headKeyEncoded).publicKey,
    kid: keyTarget(headKeyEncoded),
    inceptionKey: decodeKey(inceptionKeyEncoded).publicKey,
  }
}

async function denySet(
  resolver: { resolveDenySet?: (did: string) => Promise<ReadonlySet<string>> },
  did: string,
): Promise<ReadonlySet<string>> {
  if (resolver.resolveDenySet == null) {
    throw new Error('resolver publishes no deny set')
  }
  return await resolver.resolveDenySet(did)
}

async function buildRevokedLog(revokedSeed: Uint8Array) {
  const icp = await createInception({ seed: revokedSeed, profile: 0 })
  const did = didFromInception(icp.event)
  const rot = await createRotate({
    seed: revokedSeed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  const retiredKey = icp.event.k[0]
  if (retiredKey == null) throw new Error('expected an inception key')
  const denyEntry = keyTarget(retiredKey)
  const rev = await createRotate({
    seed: revokedSeed,
    profile: 0,
    did,
    prior: rot.event,
    snapshot: { members: [], deny: [denyEntry] },
  })
  return {
    did,
    icp,
    rot,
    rev,
    denyEntry,
    full: [icp, rot, rev] as Array<SignedEvent>,
    truncated: [icp, rot] as Array<SignedEvent>,
  }
}

function chainOnly(chain: Array<SignedEvent>): ControllerLog {
  return { chain, events: [] }
}

async function headDeny(did: string, log: Array<SignedEvent>): Promise<ReadonlySet<string>> {
  const folded = await foldLog({ did, input: { chain: log, events: [] } })
  if (!folded.ok) {
    throw new Error(`log did not fold: ${folded.reason}`)
  }
  const head = folded.states[folded.states.length - 1]
  if (head == null) throw new Error('expected a folded head state')
  return head.deny
}

const TRUNCATION_SEED = new Uint8Array(32).fill(2)
const FORK_SEED = new Uint8Array(32).fill(3)
const OBSERVED_SEED = new Uint8Array(32).fill(4)
const OVERWRITE_SEED = new Uint8Array(32).fill(9)
const RACE_SEED = new Uint8Array(32).fill(10)
const FIRST_RACE_SEED = new Uint8Array(32).fill(11)
const THROW_SEED = new Uint8Array(32).fill(13)
const LEGACY_SEED = new Uint8Array(32).fill(12)
const UNCHANGED_SEED = new Uint8Array(32).fill(14)
const RESOLVED_SEED = new Uint8Array(32).fill(15)
const TRANSACTION_RACE_SEED = new Uint8Array(32).fill(18)
const TRANSACTION_FIRST_RACE_SEED = new Uint8Array(32).fill(19)

async function buildAdd({ did, log, logSeed, name }: BuildAddParams) {
  const folded = await foldLog({ did, input: { chain: log, events: [] } })
  if (!folded.ok) throw new Error(`log did not fold: ${folded.reason}`)
  const head = folded.states[folded.states.length - 1]
  const key = head?.keys[0]
  if (head == null || key == null) throw new Error('expected a folded head state')
  return await createAdd({
    did,
    head,
    parents: ['epoch'],
    seed: logSeed,
    profile: 0,
    member: { did: `did:key:${name}`, key, lease: 1_000 },
  })
}

function memberNames(log: ControllerLog | undefined): Array<string> {
  return (log?.events ?? [])
    .map((signed) => (signed.event as Extract<EpochEvent, { t: 'add' }>).did)
    .sort()
}

function appendEvent(
  base: Array<SignedEvent>,
  event: SignedEvent<EpochEvent>,
): (current: ControllerLog | undefined) => Promise<ControllerLog> {
  return async (current) => {
    await new Promise((resolve) => setTimeout(resolve, 5))
    return { chain: current?.chain ?? base, events: [...(current?.events ?? []), event] }
  }
}

export function controllerStoreCases(
  harness: StoreHarness,
  options: { tablePrefix?: string } = {},
): void {
  const { tablePrefix } = options
  let db: HozonDB
  let store: ControllerStoreAPI
  let competingDB: HozonDB
  let competingStore: ControllerStoreAPI
  let adapter: Adapter
  let rows: Kysely<ControllerStoreTables>

  async function put(did: string, chain: Array<SignedEvent>): Promise<void> {
    await store.merge({ did, update: async () => chainOnly(chain) })
  }

  beforeAll(async () => {
    adapter = await harness.createAdapter()
    db = new HozonDB({ adapter, tablePrefix })
    db.register(controllerStoreDefinition)
    db.register({
      name: 'controller-rows',
      migrations: {},
      createAPI: (rowsDB: Kysely<ControllerStoreTables>) => rowsDB,
    })
    store = await getControllerStore(db)
    rows = await db.getStore<Kysely<ControllerStoreTables>>('controller-rows')
    competingDB = new HozonDB({ adapter: await harness.reopen(), tablePrefix })
    competingDB.register(controllerStoreDefinition)
    competingStore = await getControllerStore(competingDB)
  }, 60_000)

  afterAll(async () => {
    await competingDB?.close()
    await db?.close()
    await harness.cleanup()
  })

  test('merge and observation persist caller wall time', async () => {
    const atTime = 1_700_000_000
    const did = 'did:key:clock'
    await store.merge({ did, atTime, update: async () => ({ chain: [], events: [] }) })
    expect((await store.getObservedAt(did))?.getTime()).toBe(atTime * 1000)
    await store.markObserved({ did, atTime: atTime + 1 })
    expect((await store.getObservedAt(did))?.getTime()).toBe((atTime + 1) * 1000)
  })

  test('registers and round-trips a stored log', async () => {
    const { did, log } = await buildRotatedLog()
    await put(did, log)
    expect(await store.get(did)).toEqual(chainOnly(log))
  })

  test('resolves the head signing key through the store', async () => {
    const { did, log, headKey, inceptionKey, kid } = await buildRotatedLog()
    await put(did, log)

    const resolver = createControllerResolver({
      loadLog: async (loadDID) => await store.get(loadDID),
      history: store,
    })
    const resolved = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid },
    })

    expect(resolved.alg).toBe('ML-DSA-65-Ed25519')
    expect(resolved.publicKey).toEqual(headKey)
    expect(resolved.publicKey).not.toEqual(inceptionKey)
  })

  test('get returns undefined for an unknown DID', async () => {
    expect(await store.get('did:kokuin:unknown')).toBeUndefined()
  })

  test('getForUpdate outside a transaction reads without retaining a lock', async () => {
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(20))
    expect(await store.getForUpdate(did)).toBeUndefined()
    await put(did, log)
    expect(await store.getForUpdate(did)).toEqual(chainOnly(log))
    await put(did, log.slice(0, 1))
    expect(await store.getForUpdate(did)).toEqual(chainOnly(log.slice(0, 1)))
  })

  test.each([
    ['commit', 'stored', 21],
    ['rollback', 'stored', 22],
    ['commit', 'missing', 32],
    ['rollback', 'missing', 33],
  ] as const)(
    'getForUpdate holds a competing merge until host %s for a %s DID',
    async (outcome, state, seedByte) => {
      const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(seedByte))
      if (state === 'stored') await put(did, log)
      let entered = false
      let writer: Promise<ControllerLog> | undefined
      const rollback = new Error('rollback locked read')
      try {
        const host = db.withTransaction(async (tx) => {
          const locked = await getControllerStore(tx)
          expect(await locked.getForUpdate(did)).toEqual(
            state === 'stored' ? chainOnly(log) : undefined,
          )
          writer = (async () => {
            for (;;) {
              try {
                return await competingStore.merge({
                  did,
                  update: async () => {
                    entered = true
                    return chainOnly(log.slice(0, 1))
                  },
                })
              } catch (error) {
                if (
                  adapter.kind !== 'sqlite' ||
                  !(error instanceof Error) ||
                  !error.message.includes('database is locked')
                ) {
                  throw error
                }
                await new Promise((resolve) => setTimeout(resolve, 10))
              }
            }
          })()
          await new Promise((resolve) => setTimeout(resolve, 100))
          expect(entered).toBe(false)
          expect(await locked.get(did)).toEqual(state === 'stored' ? chainOnly(log) : undefined)
          if (outcome === 'rollback') throw rollback
        })
        if (outcome === 'rollback') await expect(host).rejects.toBe(rollback)
        else await host
      } finally {
        await writer
      }
      expect(entered).toBe(true)
      expect(await store.get(did)).toEqual(chainOnly(log.slice(0, 1)))
    },
  )

  test.each(['stored', 'missing'] as const)(
    'getForUpdate uses the merge key lock for a %s DID without blocking another DID',
    async (state) => {
      const { did, log } = await buildRotatedLog(
        new Uint8Array(32).fill(state === 'stored' ? 23 : 24),
      )
      const other = await buildRotatedLog(new Uint8Array(32).fill(state === 'stored' ? 25 : 26))
      if (state === 'stored') await put(did, log)
      await db.withTransaction(async (tx) => {
        const locked = await getControllerStore(tx)
        const acquired = Promise.withResolvers<void>()
        const release = Promise.withResolvers<void>()
        const holder = withKeyLock({
          provider: tx,
          table: 'controller_logs',
          key: [did],
          fn: async () => {
            acquired.resolve()
            await release.promise
          },
        })
        await acquired.promise
        let read = false
        const reader = locked.getForUpdate(did).then((current) => {
          read = true
          return current
        })
        try {
          await locked.merge({ did: other.did, update: async () => chainOnly(other.log) })
          await new Promise((resolve) => setTimeout(resolve, 50))
          expect(read).toBe(false)
          expect(await locked.get(other.did)).toEqual(chainOnly(other.log))
        } finally {
          release.resolve()
          await holder
          await reader
        }
        expect(await reader).toEqual(state === 'stored' ? chainOnly(log) : undefined)
      })
    },
  )

  test('getForUpdate allows another DID to merge in an independent Postgres transaction', async ({
    skip,
  }) => {
    if (adapter.kind !== 'postgres') {
      skip()
      return
    }
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(27))
    const other = await buildRotatedLog(new Uint8Array(32).fill(28))
    await put(did, log)
    await db.withTransaction(async (tx) => {
      const locked = await getControllerStore(tx)
      await locked.getForUpdate(did)
      await store.merge({ did: other.did, update: async () => chainOnly(other.log) })
      expect(await locked.get(did)).toEqual(chainOnly(log))
    })
    expect(await store.get(other.did)).toEqual(chainOnly(other.log))
  })

  test.each(['explicit', 'default'] as const)(
    'markObserved with %s time refreshes an unchanged log without reporting a change',
    async (time) => {
      const { did, log } = await buildRotatedLog(
        new Uint8Array(32).fill(time === 'explicit' ? 29 : 30),
      )
      await put(did, log)
      const past = new Date('2020-01-01T00:00:00.000Z')
      await rows
        .updateTable('controller_logs')
        .set({ updated_at: adapter.encodeTimestamp(past) as number })
        .where('did', '=', did)
        .execute()
      const snapshot = async () => {
        return await rows
          .selectFrom('controller_logs')
          .select([sql<string>`cast(log as text)`.as('bytes'), 'created_at'])
          .where('did', '=', did)
          .executeTakeFirstOrThrow()
      }
      const before = await snapshot()
      const at = new Date('2030-01-02T03:04:05.000Z')
      const started = Date.now()
      await db.withTransaction(async (tx) => {
        const logs = await getControllerStore(tx)
        let changed = true
        await logs.merge({
          did,
          update: async (current) => {
            const next = (
              await authoritativeLog({
                did,
                loaded: chainOnly(log),
                seen: current,
                context: 'sync',
              })
            ).log
            changed = next !== current
            return next
          },
        })
        expect(changed).toBe(false)
        expect(
          await logs.markObserved({ did, at: time === 'explicit' ? at : undefined }),
        ).toBeUndefined()
      })
      const observed = (await store.getObservedAt(did))?.getTime()
      if (time === 'explicit') expect(observed).toBe(at.getTime())
      else {
        expect(observed).toBeGreaterThanOrEqual(Math.floor(started / 1000) * 1000)
        expect(observed).toBeLessThanOrEqual(Date.now())
      }
      expect(await snapshot()).toEqual(before)
      expect(await store.get(did)).toEqual(chainOnly(log))
    },
  )

  test('markObserved preserves legacy log bytes and the creation time', async () => {
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(34))
    await insertUnstamped(did, log)
    const snapshot = async () => {
      return await rows
        .selectFrom('controller_logs')
        .select([sql<string>`cast(log as text)`.as('bytes'), 'created_at'])
        .where('did', '=', did)
        .executeTakeFirstOrThrow()
    }
    const before = await snapshot()
    const at = new Date('2030-02-03T04:05:06.000Z')
    await store.markObserved({ did, at })
    expect(await store.getObservedAt(did)).toEqual(at)
    expect(await snapshot()).toEqual(before)
    expect(await store.get(did)).toEqual(chainOnly(log))
  })

  test('markObserved on an unknown DID is a no-op', async () => {
    const did = 'did:kokuin:unobserved'
    expect(await store.markObserved({ did })).toBeUndefined()
    expect(await store.get(did)).toBeUndefined()
    expect(await store.getObservedAt(did)).toBeUndefined()
  })

  test('markObserved joins a host transaction and rolls back with it', async () => {
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(31))
    await put(did, log)
    const before = await store.getObservedAt(did)
    const at = new Date('2030-01-01T00:00:00.000Z')
    await expect(
      db.withTransaction(async (tx) => {
        const logs = await getControllerStore(tx)
        await logs.markObserved({ did, at })
        expect(await logs.getObservedAt(did)).toEqual(at)
        throw new Error('rollback observation')
      }),
    ).rejects.toThrow('rollback observation')
    expect(await store.getObservedAt(did)).toEqual(before)
  })

  test('merge writes what the update returns: a shorter later log overwrites a longer stored one', async () => {
    const icp = await createInception({ seed: OVERWRITE_SEED, profile: 0 })
    const did = didFromInception(icp.event)
    const rot = await createRotate({
      seed: OVERWRITE_SEED,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const long = [icp, rot] as Array<SignedEvent>
    const short = [icp] as Array<SignedEvent>

    await put(did, long)
    expect(await store.get(did)).toEqual(chainOnly(long))

    await put(did, short)
    expect(await store.get(did)).toEqual(chainOnly(short))
  })

  test('merge applies the update to the stored log and returns it', async () => {
    const { did, log } = await buildRotatedLog(RACE_SEED)
    const added = await buildAdd({ did, log, logSeed: RACE_SEED, name: 'one' })
    let seen: ControllerLog | undefined = chainOnly([])

    const first = await store.merge({
      did,
      update: async (current) => {
        seen = current
        return chainOnly(log)
      },
    })
    expect(seen).toBeUndefined()
    expect(first).toEqual(chainOnly(log))

    const second = await store.merge({
      did,
      update: async (current) => {
        seen = current
        return { chain: log, events: [added] }
      },
    })
    expect(seen).toEqual(chainOnly(log))
    expect(second).toEqual({ chain: log, events: [added] })
    expect(await store.get(did)).toEqual({ chain: log, events: [added] })
  })

  test('a throwing update writes nothing', async () => {
    const { did, log } = await buildRotatedLog(THROW_SEED)
    await put(did, log)
    const before = await store.get(did)
    await expect(
      store.merge({
        did,
        update: async () => {
          throw new Error('refused')
        },
      }),
    ).rejects.toThrow('refused')
    expect(await store.get(did)).toEqual(before)
    expect(before).toEqual(chainOnly(log))
  })

  test('two concurrent merges for one stored DID both land', async () => {
    const { did, log } = await buildRotatedLog(RACE_SEED)
    await put(did, log)
    const a = await buildAdd({ did, log, logSeed: RACE_SEED, name: 'a' })
    const b = await buildAdd({ did, log, logSeed: RACE_SEED, name: 'b' })
    let issued: () => void = () => {}
    const secondIssued = new Promise<void>((resolve) => {
      issued = resolve
    })
    const slow = appendEvent(log, a)
    const first = store.merge({
      did,
      update: async (current) => {
        await secondIssued
        return await slow(current)
      },
    })
    const second = store.merge({ did, update: appendEvent(log, b) })
    issued()
    await Promise.all([first, second])
    expect(memberNames(await store.get(did))).toEqual(['did:key:a', 'did:key:b'])
  })

  test.each([
    ['stored', TRANSACTION_RACE_SEED],
    ['new', TRANSACTION_FIRST_RACE_SEED],
  ] as const)(
    'two concurrent merges for one %s DID in the same transaction both land',
    async (state, logSeed) => {
      const { did, log } = await buildRotatedLog(logSeed)
      if (state === 'stored') await put(did, log)
      else expect(await store.get(did)).toBeUndefined()
      const a = await buildAdd({ did, log, logSeed, name: 'a' })
      const b = await buildAdd({ did, log, logSeed, name: 'b' })

      await db.withTransaction(async (tx) => {
        const logs = await getControllerStore(tx)
        let issued: () => void = () => {}
        const secondIssued = new Promise<void>((resolve) => {
          issued = resolve
        })
        const slow = appendEvent(log, a)
        let secondCurrent: ControllerLog | undefined
        const first = logs.merge({
          did,
          update: async (current) => {
            await secondIssued
            return await slow(current)
          },
        })
        const appendSecond = appendEvent(log, b)
        const second = logs.merge({
          did,
          update: async (current) => {
            secondCurrent = current
            return await appendSecond(current)
          },
        })
        issued()
        const [firstResult] = await Promise.all([first, second])
        expect(memberNames(await logs.get(did))).toEqual(['did:key:a', 'did:key:b'])
        expect(secondCurrent).toEqual(firstResult)
      })
      expect(memberNames(await store.get(did))).toEqual(['did:key:a', 'did:key:b'])
    },
  )

  test('two concurrent first merges for a new DID both land', async () => {
    const { did, log } = await buildRotatedLog(FIRST_RACE_SEED)
    const a = await buildAdd({ did, log, logSeed: FIRST_RACE_SEED, name: 'a' })
    const b = await buildAdd({ did, log, logSeed: FIRST_RACE_SEED, name: 'b' })
    expect(await store.get(did)).toBeUndefined()
    await Promise.all([
      store.merge({ did, update: appendEvent(log, a) }),
      store.merge({ did, update: appendEvent(log, b) }),
    ])
    expect(memberNames(await store.get(did))).toEqual(['did:key:a', 'did:key:b'])
  })

  test('a legacy array row decodes as a chain with no epoch events', async () => {
    const { did, log } = await buildRotatedLog(LEGACY_SEED)
    await rows
      .insertInto('controller_logs')
      .values({ did, log: adapter.encodeJSON(log) as ControllerLog })
      .execute()
    expect(await store.get(did)).toEqual(chainOnly(log))

    let seen: ControllerLog | undefined
    await store.merge({
      did,
      update: async (current) => {
        seen = current
        return current as ControllerLog
      },
    })
    expect(seen).toEqual(chainOnly(log))
    expect(await store.get(did)).toEqual(chainOnly(log))
    await store.merge({ did, update: async (current) => ({ ...(current as ControllerLog) }) })
    expect(await store.get(did)).toEqual(chainOnly(log))
  })

  async function insertUnstamped(did: string, log: unknown): Promise<void> {
    await rows
      .insertInto('controller_logs')
      .values({ did, log: adapter.encodeJSON(log) as ControllerLog })
      .execute()
  }

  async function stampOf(did: string): Promise<unknown> {
    const row = await rows
      .selectFrom('controller_logs')
      .select('updated_at')
      .where('did', '=', did)
      .executeTakeFirst()
    return row?.updated_at
  }

  test('an update returning the current log writes nothing', async () => {
    const { did, log } = await buildRotatedLog(UNCHANGED_SEED)
    await insertUnstamped(did, chainOnly(log))
    const returned = await store.merge({
      did,
      update: async (current) => current as ControllerLog,
    })
    expect(returned).toEqual(chainOnly(log))
    expect(await stampOf(did)).toBeNull()
    expect(await store.getObservedAt(did)).toBeInstanceOf(Date)
  })

  test('a resolution that learns nothing new writes nothing', async () => {
    const { did, log, kid } = await buildRotatedLog(RESOLVED_SEED)
    await insertUnstamped(did, chainOnly(log))
    const resolver = createControllerResolver({
      loadLog: async () => chainOnly(log),
      history: store,
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid },
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid },
    })
    expect(await stampOf(did)).toBeNull()
  })

  test('a row that is not JSON at all is no memory, and the next merge replaces it', async () => {
    if (adapter.kind === 'postgres') return
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(16))
    await rows
      .insertInto('controller_logs')
      .values({ did, log: '{"chain": [' as unknown as ControllerLog })
      .execute()
    expect(await store.get(did)).toBeUndefined()
    let seen: ControllerLog | undefined = chainOnly(log)
    await store.merge({
      did,
      update: async (current) => {
        seen = current
        return chainOnly(log)
      },
    })
    expect(seen).toBeUndefined()
    expect(await store.get(did)).toEqual(chainOnly(log))
  })

  test('a stored value that is neither a log nor a legacy array is no memory', async () => {
    const did = 'did:kokuin:malformed'
    await rows
      .insertInto('controller_logs')
      .values({ did, log: adapter.encodeJSON({ nope: true }) as ControllerLog })
      .execute()
    expect(await store.get(did)).toBeUndefined()
  })

  async function snapshot(did: string) {
    return await rows
      .selectFrom('controller_logs')
      .selectAll()
      .select(sql<string>`cast(log as text)`.as('bytes'))
      .where('did', '=', did)
      .executeTakeFirstOrThrow()
  }

  async function expectRefusal(logs: ControllerStoreAPI, did: string): Promise<void> {
    for (const read of [() => logs.get(did), () => logs.getForUpdate(did)]) {
      await expect(read()).rejects.toBeInstanceOf(UnreadableControllerLogError)
      await expect(read()).rejects.toMatchObject({
        did,
        message: `Unreadable controller log for ${did}`,
      })
      await expect(read()).rejects.not.toHaveProperty('cause')
    }
    let called = false
    await expect(
      logs.merge({
        did,
        update: async () => {
          called = true
          return { chain: [], events: [] }
        },
      }),
    ).rejects.toBeInstanceOf(UnreadableControllerLogError)
    expect(called).toBe(false)
  }

  test('merge refuses unknown callback fields before inserting or replacing a log', async () => {
    const fixture: { log: ControllerLog; paths: Array<Array<string | number>> } = JSON.parse(
      readFileSync(new URL('../../controller/test/unknown-fields.json', import.meta.url), 'utf8'),
    )
    for (const [index, path] of fixture.paths.entries()) {
      const did = `did:kokuin:invalid-merge-${index}`
      const log = structuredClone(fixture.log)
      let target: unknown = log
      for (const key of path) target = (target as Record<string | number, unknown>)[key]
      Object.assign(target as object, { unknown: true })
      await expect(store.merge({ did, update: async () => log })).rejects.toThrow(/^malformed log$/)
      expect(
        await rows
          .selectFrom('controller_logs')
          .selectAll()
          .where('did', '=', did)
          .executeTakeFirst(),
      ).toBeUndefined()
      await store.merge({ did, update: async () => fixture.log })
      const before = await snapshot(did)
      await expect(store.merge({ did, update: async () => log })).rejects.toThrow(/^malformed log$/)
      expect(await snapshot(did)).toEqual(before)
      await expect(
        store.merge({
          did,
          update: async (current) => {
            if (current === undefined) throw new Error('expected stored log')
            let target: unknown = current
            for (const key of path) target = (target as Record<string | number, unknown>)[key]
            Object.assign(target as object, { unknown: true })
            return current
          },
        }),
      ).rejects.toThrow(/^malformed log$/)
      expect(await snapshot(did)).toEqual(before)
    }
  })

  test('unknown wire fields are unreadable on every stored-log read path', async () => {
    const fixture: { log: ControllerLog; paths: Array<Array<string | number>> } = JSON.parse(
      readFileSync(new URL('../../controller/test/unknown-fields.json', import.meta.url), 'utf8'),
    )
    for (const [index, path] of fixture.paths.entries()) {
      const log = structuredClone(fixture.log)
      let target: unknown = log
      for (const key of path) target = (target as Record<string | number, unknown>)[key]
      Object.assign(target as object, { unknown: true })
      for (const legacy of [false, true]) {
        if (legacy && (path.length === 0 || path[0] === 'events')) continue
        const did = `did:kokuin:unknown-field-${index}-${legacy}`
        await rows
          .insertInto('controller_logs')
          .values({
            did,
            log: adapter.encodeJSON(legacy ? log.chain : log) as ControllerLog,
          })
          .execute()
        expect(await store.get(did)).toBeUndefined()
        expect(await store.getForUpdate(did)).toBeUndefined()
        await expect(
          store.merge({
            did,
            update: async (current) => {
              expect(current).toBeUndefined()
              return log
            },
          }),
        ).rejects.toThrow(/^malformed log$/)
        protectControllerLog(db, did)
        await expectRefusal(store, did)
      }
    }
  })

  describe.each(['base', 'scope', 'transaction', 'savepoint'] as const)(
    'database protection registered through %s',
    (binding) => {
      test.each(['not-json', 'not-log'] as const)(
        'refuses an unreadable %s row in every store without changing it',
        async (damage) => {
          if (damage === 'not-json' && adapter.kind === 'postgres') return
          const did = `did:kokuin:protected-${binding}-${damage}`
          const value =
            damage === 'not-json' ? '{"chain": [' : adapter.encodeJSON({ secret: 'damaged' })
          await rows
            .insertInto('controller_logs')
            .values({ did, log: value as ControllerLog })
            .execute()
          const before = await snapshot(did)
          expect(await store.get(did)).toBeUndefined()
          const activate = async (provider: StoreProvider) => {
            const openedBefore = await getControllerStore(provider)
            expect(await openedBefore.get(did)).toBeUndefined()
            protectControllerLog(provider, did)
            protectControllerLog(provider, did)
            await expectRefusal(openedBefore, did)
            await expectRefusal(await getControllerStore(provider), did)
          }
          if (binding === 'base') await activate(db)
          if (binding === 'scope') await db.withScope(activate)
          if (binding === 'transaction') await db.withTransaction(activate)
          if (binding === 'savepoint') {
            await db.withTransaction(async (tx) => {
              if (tx.withSavepoint == null) throw new Error('expected savepoint support')
              await tx.withSavepoint(activate)
              await expectRefusal(await getControllerStore(tx), did)
            })
          }
          await expectRefusal(store, did)
          await db.withScope(async (scope) => {
            await expectRefusal(await getControllerStore(scope), did)
          })
          await db.withTransaction(async (tx) => {
            await expectRefusal(await getControllerStore(tx), did)
            if (tx.withSavepoint == null) throw new Error('expected savepoint support')
            await tx.withSavepoint(async (savepoint) => {
              await expectRefusal(await getControllerStore(savepoint), did)
            })
          })
          expect(await snapshot(did)).toEqual(before)
        },
      )
    },
  )

  test('protection leaves other DIDs and another database unchanged', async () => {
    const did = 'did:kokuin:protected-isolated'
    const otherDID = 'did:kokuin:unprotected-isolated'
    await insertUnstamped(did, { secret: 'damaged' })
    await insertUnstamped(otherDID, { secret: 'other-damage' })
    protectControllerLog(db, did)
    const before = await snapshot(did)
    await expectRefusal(store, did)
    for (const [logs, targetDID] of [
      [store, otherDID],
      [competingStore, did],
    ] as const) {
      expect(await logs.get(targetDID)).toBeUndefined()
      expect(await logs.getForUpdate(targetDID)).toBeUndefined()
      await logs.merge({
        did: targetDID,
        update: async (current) => {
          expect(current).toBeUndefined()
          return { chain: [], events: [] }
        },
      })
      expect(await logs.get(targetDID)).toEqual({ chain: [], events: [] })
    }
    expect(await store.get(did)).toEqual({ chain: [], events: [] })
    expect((await snapshot(did)).bytes).not.toEqual(before.bytes)
  })

  test('a protected missing row can be created and a healthy row can be read and merged', async () => {
    const { did, log } = await buildRotatedLog(new Uint8Array(32).fill(35))
    protectControllerLog(db, did)
    expect(await store.get(did)).toBeUndefined()
    expect(await store.getForUpdate(did)).toBeUndefined()
    await store.merge({
      did,
      update: async (current) => {
        expect(current).toBeUndefined()
        return chainOnly(log.slice(0, 1))
      },
    })
    expect(await store.get(did)).toEqual(chainOnly(log.slice(0, 1)))
    expect(await store.getForUpdate(did)).toEqual(chainOnly(log.slice(0, 1)))
    await store.merge({
      did,
      update: async (current) => {
        expect(current).toEqual(chainOnly(log.slice(0, 1)))
        return chainOnly(log)
      },
    })
    expect(await store.get(did)).toEqual(chainOnly(log))
  })

  test('refusal is decided from the row inside merge after an earlier missing read', async () => {
    const did = 'did:kokuin:damaged-after-read'
    protectControllerLog(db, did)
    expect(await store.get(did)).toBeUndefined()
    await insertUnstamped(did, { damaged: true })
    const before = await snapshot(did)
    let called = false
    await expect(
      store.merge({
        did,
        update: async () => {
          called = true
          return { chain: [], events: [] }
        },
      }),
    ).rejects.toBeInstanceOf(UnreadableControllerLogError)
    expect(called).toBe(false)
    expect(await snapshot(did)).toEqual(before)
  })

  test('resolve rejects an unknown DID', async () => {
    const resolver = createControllerResolver({
      loadLog: async (loadDID) => await store.get(loadDID),
      history: store,
    })
    await expect(
      resolver.resolve({
        did: 'did:kokuin:unknown',
        header: { keyPurpose: 'authority' },
      }),
    ).rejects.toThrow(/Unknown DID/)
  })

  test('getObservedAt returns a Date after insert and after update', async () => {
    const { did, log } = await buildRotatedLog(OBSERVED_SEED)
    expect(await store.getObservedAt(did)).toBeUndefined()

    await put(did, log)
    const first = await store.getObservedAt(did)
    expect(first).toBeInstanceOf(Date)
    expect(Math.abs((first as Date).getTime() - Date.now())).toBeLessThan(5_000)

    await put(did, log.slice(0, 1))
    const second = await store.getObservedAt(did)
    expect(second).toBeInstanceOf(Date)
    expect((second as Date).getTime()).toBeGreaterThanOrEqual((first as Date).getTime())
  })

  describe('resolver anti-truncation guard', () => {
    test('the full log folds with K denied and the truncated prefix does not -- the setup is meaningful', async () => {
      const { did, denyEntry, full, truncated } = await buildRevokedLog(TRUNCATION_SEED)
      expect((await headDeny(did, full)).has(denyEntry)).toBe(true)
      expect((await headDeny(did, truncated)).has(denyEntry)).toBe(false)
    })

    test('a truncated prefix is refused after the full log was accepted into the persistent store', async () => {
      const { did, denyEntry, full, truncated } = await buildRevokedLog(TRUNCATION_SEED)

      let served: Array<SignedEvent> = full
      const resolver = createControllerResolver({
        loadLog: async () => ({ chain: served, events: [] }),
        history: store,
      })

      expect([...(await denySet(resolver, did))]).toEqual([denyEntry])
      expect(await store.get(did)).toEqual(chainOnly(full))

      served = truncated
      await expect(denySet(resolver, did)).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
      expect(await store.get(did)).toEqual(chainOnly(full))
    })

    test('DANGEROUS BASELINE -- with no history the same prefix is answered, K missing from the deny set', async () => {
      const { did, denyEntry, truncated } = await buildRevokedLog(TRUNCATION_SEED)

      const resolver = createControllerResolver({
        loadLog: async () => ({ chain: truncated, events: [] }),
      })
      const set = await denySet(resolver, did)
      expect(set.has(denyEntry)).toBe(false)
      expect(set.size).toBe(0)
    })

    test('a genuine fork is refused after the full log was accepted', async () => {
      const { did, icp, rot, full } = await buildRevokedLog(FORK_SEED)
      const rival = await createRotate({
        seed: FORK_SEED,
        profile: 0,
        did,
        prior: rot.event,
        snapshot: { members: [], deny: ['did:key:z6MkForkRivalPeerDidHere00000000000000000'] },
      })
      const fork = [icp, rot, rival] as Array<SignedEvent>

      let served: Array<SignedEvent> = full
      const resolver = createControllerResolver({
        loadLog: async () => ({ chain: served, events: [] }),
        history: store,
      })

      await denySet(resolver, did)
      expect(await store.get(did)).toEqual(chainOnly(full))

      served = fork
      await expect(denySet(resolver, did)).rejects.toThrow(LOG_FORKED)
      expect(await store.get(did)).toEqual(chainOnly(full))
    })
  })
}
