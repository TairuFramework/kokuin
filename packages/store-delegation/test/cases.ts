import type { Adapter } from '@hozon/adapter'
import { HozonDB, Kysely, type Migration, sql, TablePrefixPlugin } from '@hozon/db'
import { createCapability, createRevocationRecord } from '@kokuin/capability'
import { createIdentity, stringifyToken } from '@kokuin/token'
import { Migrator } from 'kysely/migration'
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest'

import {
  type DelegationStoreAPI,
  type DelegationStoreTables,
  delegationStoreDefinition,
  getDelegationStore,
  type InsertDelegationToken,
  type InsertRevokedCapability,
  MAX_CAP_TTL_SECONDS,
  MAX_REVOCATION_FUTURE_DRIFT_SECONDS,
  REVOCATION_GC_VERIFIED_GRACE_SECONDS,
} from '../src/index.js'
import { getDelegationMigrations } from '../src/migrations.js'

export type StoreHarness = {
  name: string
  createAdapter(): Promise<Adapter>
  cleanup(): Promise<void>
}

export async function indexNames<DB>(
  db: Kysely<DB>,
  kind: 'sqlite' | 'postgres',
  table: string,
): Promise<Array<string>> {
  const query =
    kind === 'sqlite'
      ? sql<{ name: string }>`select name from sqlite_master
        where type = 'index' and tbl_name = ${sql.lit(table)}`
      : sql<{ name: string }>`select indexname as name from pg_indexes
        where tablename = ${sql.lit(table)} and schemaname = current_schema()`
  const { rows } = await query.execute(db)
  return rows.map((row) => row.name)
}

function hlc(counter: number): string {
  return counter.toString().padStart(12, '0')
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

function delegationToken(overrides: Partial<InsertDelegationToken> = {}): InsertDelegationToken {
  return {
    jti: 'jti-1',
    grantor: 'did:key:grantor',
    audience: 'did:key:audience',
    token: 'signed-token-1',
    resource: 'doc:1',
    act: 'write',
    exp: 5_000_000_000,
    hlc: hlc(1),
    ...overrides,
  }
}

async function peer4Identity() {
  const identity = await createIdentity({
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
  expect(identity.longForm).not.toBe(identity.id)
  return identity
}

const REVOKER = 'did:key:revoker'

function revocation(overrides: Partial<InsertRevokedCapability> = {}): InsertRevokedCapability {
  return {
    jti: 'jti-1',
    revoker_did: REVOKER,
    revoked_iat: 1_700_000_000,
    revocation_token: 'signed-revocation-1',
    verified_at: null,
    cap_exp: null,
    hlc: hlc(1),
    ...overrides,
  }
}

function stamp(nodeID: string): string {
  return `2026-01-01T00:00:00.000Z:000000000001:${nodeID}`
}

const TIE_BREAK_PAIRS: Array<[string, string]> = [
  ['B', 'a'],
  ['node-9', 'node-10'],
]

export function delegationStoreCases(
  harness: StoreHarness,
  options: { tablePrefix?: string } = {},
): void {
  const { tablePrefix } = options
  const prefix = tablePrefix ?? 'hozon'

  afterAll(async () => {
    await harness.cleanup()
  })

  describe('store', () => {
    let db: HozonDB
    let store: DelegationStoreAPI
    const reads: Array<{
      sql: string
      parameters: ReadonlyArray<unknown>
      rows: ReadonlyArray<unknown>
    }> = []

    beforeAll(async () => {
      const adapter = await harness.createAdapter()
      const dialect = adapter.dialect
      const patched = new WeakSet<object>()
      Object.defineProperty(adapter, 'dialect', {
        value: {
          createAdapter: () => dialect.createAdapter(),
          createIntrospector: (raw: Kysely<unknown>) => dialect.createIntrospector(raw),
          createQueryCompiler: () => dialect.createQueryCompiler(),
          createDriver: () => {
            const driver = dialect.createDriver()
            const acquire = driver.acquireConnection.bind(driver)
            driver.acquireConnection = async () => {
              const connection = await acquire()
              if (!patched.has(connection)) {
                patched.add(connection)
                const execute = connection.executeQuery.bind(connection)
                connection.executeQuery = async <R>(
                  query: Parameters<typeof execute>[0],
                  options?: Parameters<typeof execute>[1],
                ) => {
                  const result = await execute<R>(query, options)
                  reads.push({ ...query, rows: result.rows })
                  return result
                }
              }
              return connection
            }
            return driver
          },
        },
      })
      db = new HozonDB({ adapter, tablePrefix })
      db.register(delegationStoreDefinition)
      store = await getDelegationStore(db)
    }, 60_000)

    afterAll(async () => {
      vi.useRealTimers()
      await db?.close()
    })

    test('addDelegationToken inserts a fresh row and reports changed', async () => {
      const changed = await store.addDelegationToken(
        delegationToken({ grantor: 'did:key:g-fresh', audience: 'did:key:a-fresh' }),
      )
      expect(changed).toBe(true)

      const rows = await store.getDelegationTokens({
        grantor: 'did:key:g-fresh',
        audience: 'did:key:a-fresh',
      })
      expect(rows).toHaveLength(1)
      expect(rows[0]?.token).toBe('signed-token-1')
      expect(rows[0]?.resource).toBe('doc:1')
    })

    test('addDelegationToken LWW: newer HLC with changed content wins, older loses', async () => {
      const base = {
        grantor: 'did:key:g-lww',
        audience: 'did:key:a-lww',
        resource: 'doc:lww',
      }
      await store.addDelegationToken(delegationToken({ ...base, token: 'v1', hlc: hlc(5) }))

      const older = await store.addDelegationToken(
        delegationToken({ ...base, token: 'v-old', hlc: hlc(4) }),
      )
      expect(older).toBe(false)
      let rows = await store.getDelegationTokens({ grantor: base.grantor, audience: base.audience })
      expect(rows).toHaveLength(1)
      expect(rows[0]?.token).toBe('v1')

      expect(
        await store.addDelegationToken(
          delegationToken({ ...base, jti: 'jti-equal-lww', token: 'v-equal', hlc: hlc(5) }),
        ),
      ).toBe(false)
      expect((await store.getDelegationTokens(base)).map((row) => row.token)).toEqual(['v1'])

      const newer = await store.addDelegationToken(
        delegationToken({ ...base, token: 'v2', hlc: hlc(6) }),
      )
      expect(newer).toBe(true)
      rows = await store.getDelegationTokens({ grantor: base.grantor, audience: base.audience })
      expect(rows).toHaveLength(1)
      expect(rows[0]?.token).toBe('v2')
    })

    test('a replaced grant stays reachable for revocation while active readers return its replacement', async () => {
      const grantor = 'did:key:g-replaced'
      const audience = 'did:key:a-replaced'
      const base = { grantor, audience, resource: 'doc:replaced' }
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'jti-replaced-a', token: 'grant-a', hlc: hlc(1) }),
      )
      expect(
        await store.addDelegationToken(
          delegationToken({ ...base, jti: 'jti-replaced-b', token: 'grant-b', hlc: hlc(2) }),
        ),
      ).toBe(true)

      const original = await store.getDelegationTokenByGrantorJTI({
        grantor,
        jti: 'jti-replaced-a',
      })
      expect(original?.token).toBe('grant-a')
      expect(
        (await store.listDelegationTokensByJTI('jti-replaced-a')).map((row) => row.token),
      ).toEqual(['grant-a'])
      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-replaced-b'])
      expect(
        (await store.getHeldTokens({ audience, atTime: 1_000 })).map((row) => row.jti),
      ).toEqual(['jti-replaced-b'])
      expect((await store.listIssuedTokens(grantor)).map((row) => row.jti)).toEqual([
        'jti-replaced-b',
      ])

      await store.addRevocation(
        revocation({
          jti: 'jti-replaced-a',
          revoker_did: grantor,
          verified_at: 1_700_000_001,
          cap_exp: original?.exp,
        }),
      )
      expect((await store.getHeldRevocations({ audience })).map((row) => row.jti)).toEqual([
        'jti-replaced-a',
      ])
      expect(
        (await store.getHeldTokens({ audience, atTime: 1_000 })).map((row) => row.jti),
      ).toEqual(['jti-replaced-b'])
    })

    test('unrevoked superseded grants list only live replaced rows for one key', async () => {
      const grantor = 'did:key:g-superseded-live'
      const audience = 'did:key:a-superseded-live'
      const base = { grantor, audience, resource: 'doc:superseded-live' }
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'live-a', token: 'grant-live-a', exp: 5_000, hlc: hlc(1) }),
      )
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'expired-b', token: 'grant-b', exp: 900, hlc: hlc(2) }),
      )
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'revoked-c', token: 'grant-c', exp: 5_000, hlc: hlc(3) }),
      )
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'live-d', token: 'grant-live-d', exp: 5_000, hlc: hlc(4) }),
      )
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'active-e', token: 'grant-e', exp: 5_000, hlc: hlc(5) }),
      )
      for (const other of [
        { ...base, resource: 'doc:superseded-live-other', jti: 'other-resource' },
        { ...base, grantor: 'did:key:g-superseded-other', jti: 'other-grantor' },
        { ...base, audience: 'did:key:a-superseded-other', jti: 'other-audience' },
      ]) {
        await store.addDelegationToken(delegationToken({ ...other, exp: 5_000, hlc: hlc(1) }))
        await store.addDelegationToken(
          delegationToken({ ...other, jti: `${other.jti}-active`, exp: 5_000, hlc: hlc(2) }),
        )
        expect((await store.getDelegationTokenByGrantorJTI(other))?.superseded).toBe(1)
      }
      await store.addRevocation(revocation({ jti: 'revoked-c', revoker_did: grantor }))
      await store.addRevocation(revocation({ jti: 'live-d', revoker_did: 'did:key:someone-else' }))

      expect(
        (await store.listUnrevokedSupersededTokens({ ...base, atTime: 1_000 })).map(
          (row) => row.jti,
        ),
      ).toEqual(['live-a', 'live-d'])
    })

    test('replaying an older superseded grant does not replace the active grant', async () => {
      const grantor = 'did:key:g-replaced-replay'
      const audience = 'did:key:a-replaced-replay'
      const base = { grantor, audience, resource: 'doc:replaced-replay' }
      const original = delegationToken({
        ...base,
        jti: 'jti-replaced-replay-a',
        token: 'grant-a',
        hlc: hlc(1),
      })
      await store.addDelegationToken(original)
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'jti-replaced-replay-b', token: 'grant-b', hlc: hlc(3) }),
      )

      expect(
        await store.addDelegationToken({ ...original, token: 'stale-grant-a', hlc: hlc(2) }),
      ).toBe(false)
      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-replaced-replay-b'])
      expect(
        (await store.getDelegationTokenByGrantorJTI({ grantor, jti: original.jti }))?.token,
      ).toBe('grant-a')
    })

    test.each([false, true])(
      'a superseded JTI returns with a winning HLC (rollback: %s)',
      async (rollback) => {
        const base = {
          grantor: `did:key:g-reactivated-${rollback}`,
          audience: `did:key:a-reactivated-${rollback}`,
          resource: 'doc:reactivated',
        }
        const original = delegationToken({
          ...base,
          jti: `reactivated-a-${rollback}`,
          token: 'grant-a',
          hlc: hlc(1),
        })
        const replacement = delegationToken({
          ...base,
          jti: `reactivated-b-${rollback}`,
          token: 'grant-b',
          hlc: hlc(3),
        })
        await store.addDelegationToken(original)
        await store.addDelegationToken(replacement)
        expect((await store.getDelegationTokenByGrantorJTI(original))?.superseded).toBe(1)

        const returning = {
          ...original,
          token: 'grant-a-new',
          act: 'read',
          exp: 6_000,
          hlc: hlc(4),
        }
        const reactivate = async (target: DelegationStoreAPI) => {
          expect(await target.addDelegationToken(returning)).toBe(true)
          expect(await target.getDelegationTokens(base)).toEqual([
            expect.objectContaining({ ...returning, superseded: 0 }),
          ])
          expect(await target.getDelegationTokenByGrantorJTI(replacement)).toMatchObject({
            ...replacement,
            superseded: 1,
          })
        }

        if (rollback) {
          const aborted = new Error('abort reactivation')
          await expect(
            db.withTransaction<{ delegation: DelegationStoreAPI }, void>(async (tx) => {
              await reactivate(await tx.getStore('delegation'))
              throw aborted
            }),
          ).rejects.toBe(aborted)
          expect(await store.getDelegationTokens(base)).toEqual([
            expect.objectContaining({ ...replacement, superseded: 0 }),
          ])
          expect(await store.getDelegationTokenByGrantorJTI(original)).toMatchObject({
            ...original,
            superseded: 1,
          })
        } else {
          await reactivate(store)
        }
      },
    )

    test('an older unseen grant stays revocable while the newer grant remains active', async () => {
      const grantor = 'did:key:g-out-of-order'
      const audience = 'did:key:a-out-of-order'
      const base = { grantor, audience, resource: 'doc:out-of-order' }
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'jti-out-of-order-b', token: 'grant-b', hlc: hlc(2) }),
      )

      expect(
        await store.addDelegationToken(
          delegationToken({ ...base, jti: 'jti-out-of-order-a', token: 'grant-a', hlc: hlc(1) }),
        ),
      ).toBe(false)

      expect(
        (await store.getDelegationTokenByGrantorJTI({ grantor, jti: 'jti-out-of-order-a' }))?.token,
      ).toBe('grant-a')
      expect(
        (await store.listDelegationTokensByJTI('jti-out-of-order-a')).map((row) => row.token),
      ).toEqual(['grant-a'])
      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-out-of-order-b'])
      expect(
        (await store.getHeldTokens({ audience, atTime: 1_000 })).map((row) => row.jti),
      ).toEqual(['jti-out-of-order-b'])
      expect((await store.listIssuedTokens(grantor)).map((row) => row.jti)).toEqual([
        'jti-out-of-order-b',
      ])
    })

    test('concurrent replacements keep the highest HLC active without losing the original grant', async () => {
      const grantor = 'did:key:g-replaced-concurrent'
      const audience = 'did:key:a-replaced-concurrent'
      const base = { grantor, audience, resource: 'doc:replaced-concurrent' }
      await store.addDelegationToken(
        delegationToken({
          ...base,
          jti: 'jti-replaced-concurrent-a',
          token: 'grant-a',
          hlc: hlc(1),
        }),
      )

      await Promise.all([
        store.addDelegationToken(
          delegationToken({
            ...base,
            jti: 'jti-replaced-concurrent-b',
            token: 'grant-b',
            hlc: hlc(2),
          }),
        ),
        store.addDelegationToken(
          delegationToken({
            ...base,
            jti: 'jti-replaced-concurrent-c',
            token: 'grant-c',
            hlc: hlc(3),
          }),
        ),
      ])

      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-replaced-concurrent-c'])
      expect(
        (await store.getDelegationTokenByGrantorJTI({ grantor, jti: 'jti-replaced-concurrent-a' }))
          ?.token,
      ).toBe('grant-a')
    })

    test('concurrent replacements share an ambient transaction without losing grant history', async () => {
      const grantor = 'did:key:g-replaced-ambient'
      const audience = 'did:key:a-replaced-ambient'
      const base = { grantor, audience, resource: 'doc:replaced-ambient' }
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'jti-replaced-ambient-a', token: 'grant-a', hlc: hlc(1) }),
      )

      await db.withTransaction<{ delegation: DelegationStoreAPI }, void>(async (tx) => {
        const scoped = await tx.getStore('delegation')
        await Promise.all([
          scoped.addDelegationToken(
            delegationToken({
              ...base,
              jti: 'jti-replaced-ambient-b',
              token: 'grant-b',
              hlc: hlc(2),
            }),
          ),
          scoped.addDelegationToken(
            delegationToken({
              ...base,
              jti: 'jti-replaced-ambient-c',
              token: 'grant-c',
              hlc: hlc(3),
            }),
          ),
        ])
      })

      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-replaced-ambient-c'])
      expect(
        (await store.getDelegationTokenByGrantorJTI({ grantor, jti: 'jti-replaced-ambient-a' }))
          ?.token,
      ).toBe('grant-a')
    })

    test.each([false, true])(
      'concurrent fresh-key grants retain every JTI and activate the highest HLC (ambient: %s)',
      async (ambient) => {
        const base = {
          grantor: `did:key:g-fresh-race-${ambient}`,
          audience: `did:key:a-fresh-race-${ambient}`,
          resource: 'doc:fresh-race',
        }
        const lower = delegationToken({
          ...base,
          jti: `fresh-race-a-${ambient}`,
          token: 'grant-a',
          hlc: hlc(1),
        })
        const higher = delegationToken({
          ...base,
          jti: `fresh-race-b-${ambient}`,
          token: 'grant-b',
          hlc: hlc(3),
        })
        expect(await store.getDelegationTokens(base)).toEqual([])
        const race = async (target: DelegationStoreAPI) => {
          await Promise.all([target.addDelegationToken(lower), target.addDelegationToken(higher)])
        }
        if (ambient) {
          await db.withTransaction<{ delegation: DelegationStoreAPI }, void>(async (tx) => {
            await race(await tx.getStore('delegation'))
          })
        } else {
          await race(store)
        }
        expect(await store.getDelegationTokens(base)).toEqual([
          expect.objectContaining({ ...higher, superseded: 0 }),
        ])
        expect(await store.getDelegationTokenByGrantorJTI(lower)).toMatchObject({
          ...lower,
          superseded: 1,
        })
        expect(await store.getDelegationTokenByGrantorJTI(higher)).toMatchObject({
          ...higher,
          superseded: 0,
        })
      },
    )

    test('rolling back a grant replacement restores the active grant and removes its replacement', async () => {
      const grantor = 'did:key:g-replaced-rollback'
      const audience = 'did:key:a-replaced-rollback'
      const base = { grantor, audience, resource: 'doc:replaced-rollback' }
      await store.addDelegationToken(
        delegationToken({ ...base, jti: 'jti-replaced-rollback-a', token: 'grant-a', hlc: hlc(1) }),
      )

      await expect(
        db.withTransaction<{ delegation: DelegationStoreAPI }, void>(async (tx) => {
          const scoped = await tx.getStore('delegation')
          await scoped.addDelegationToken(
            delegationToken({
              ...base,
              jti: 'jti-replaced-rollback-b',
              token: 'grant-b',
              hlc: hlc(2),
            }),
          )
          throw new Error('abort replacement')
        }),
      ).rejects.toThrow('abort replacement')

      expect(
        (await store.getDelegationTokens({ grantor, audience })).map((row) => row.jti),
      ).toEqual(['jti-replaced-rollback-a'])
      expect(
        await store.getDelegationTokenByGrantorJTI({ grantor, jti: 'jti-replaced-rollback-b' }),
      ).toBeNull()
    })

    test('a superseded grant preserves ambiguity when its grantor reused the JTI across resources', async () => {
      const grantor = 'did:key:g-replaced-ambiguous'
      const audience = 'did:key:a-replaced-ambiguous'
      const jti = 'jti-replaced-ambiguous'
      await store.addDelegationToken(
        delegationToken({ grantor, audience, jti, resource: 'doc:replaced-one', hlc: hlc(1) }),
      )
      await store.addDelegationToken(
        delegationToken({ grantor, audience, jti, resource: 'doc:replaced-two', hlc: hlc(1) }),
      )
      await store.addDelegationToken(
        delegationToken({
          grantor,
          audience,
          jti: 'jti-replaced-ambiguous-new',
          resource: 'doc:replaced-one',
          hlc: hlc(2),
        }),
      )

      await expect(store.getDelegationTokenByGrantorJTI({ grantor, jti })).rejects.toThrow(
        /Ambiguous delegation token/,
      )
      expect(
        (await store.listDelegationTokensByJTI(jti)).map((row) => row.resource).sort(),
      ).toEqual(['doc:replaced-one', 'doc:replaced-two'])
    })

    test('getDelegationTokenByGrantorJTI returns the named grantor’s token or null', async () => {
      await store.addDelegationToken(
        delegationToken({ jti: 'jti-by-jti', grantor: 'did:key:g-jti', audience: 'did:key:a-jti' }),
      )
      const found = await store.getDelegationTokenByGrantorJTI({
        jti: 'jti-by-jti',
        grantor: 'did:key:g-jti',
      })
      expect(found?.grantor).toBe('did:key:g-jti')
      expect(found?.exp).toBe(5_000_000_000)
      expect(
        await store.getDelegationTokenByGrantorJTI({
          jti: 'jti-missing',
          grantor: 'did:key:g-jti',
        }),
      ).toBeNull()
    })

    test('getDelegationTokenByGrantorJTI does not answer for a colliding grantor', async () => {
      const jti = 'jti-collision'
      await store.addDelegationToken(
        delegationToken({ jti, grantor: 'did:key:g-collide-a', audience: 'did:key:a-collide' }),
      )
      await store.addDelegationToken(
        delegationToken({ jti, grantor: 'did:key:g-collide-b', audience: 'did:key:a-collide' }),
      )

      expect(
        (await store.getDelegationTokenByGrantorJTI({ jti, grantor: 'did:key:g-collide-a' }))
          ?.grantor,
      ).toBe('did:key:g-collide-a')
      expect(
        (await store.getDelegationTokenByGrantorJTI({ jti, grantor: 'did:key:g-collide-b' }))
          ?.grantor,
      ).toBe('did:key:g-collide-b')
      expect(
        await store.getDelegationTokenByGrantorJTI({ jti, grantor: 'did:key:g-collide-c' }),
      ).toBeNull()
      expect((await store.listDelegationTokensByJTI(jti)).map((row) => row.grantor)).toEqual([
        'did:key:g-collide-a',
        'did:key:g-collide-b',
      ])
    })

    test('getDelegationTokenByGrantorJTI throws when one grantor holds two rows for a jti', async () => {
      const jti = 'jti-ambiguous'
      const grantor = 'did:key:g-ambiguous'
      await store.addDelegationToken(
        delegationToken({ jti, grantor, audience: 'did:key:a-ambiguous', resource: 'doc:one' }),
      )
      await store.addDelegationToken(
        delegationToken({ jti, grantor, audience: 'did:key:a-ambiguous', resource: 'doc:two' }),
      )

      await expect(store.getDelegationTokenByGrantorJTI({ jti, grantor })).rejects.toThrow(
        /Ambiguous delegation token/,
      )
    })

    test('listDelegationTokensByJTI returns an empty list for an unknown jti', async () => {
      expect(await store.listDelegationTokensByJTI('jti-nobody-has')).toEqual([])
    })

    test.each([
      { exp: 2_999, held: false },
      { exp: 3_000, held: true },
      { exp: 3_001, held: true },
    ])('getHeldTokens at 3000 with exp $exp returns held=$held', async ({ exp, held }) => {
      const audience = `did:key:a-exp-boundary-${exp}`
      await store.addDelegationToken(delegationToken({ audience, exp }))

      const tokens = await store.getHeldTokens({ audience, atTime: 3_000 })
      expect(tokens.map((token) => token.jti)).toEqual(held ? ['jti-1'] : [])
    })

    test.each([
      { exp: 2_999, live: false },
      { exp: 3_000, live: true },
      { exp: 3_001, live: true },
    ])(
      'listUnrevokedSupersededTokens at 3000 with exp $exp returns live=$live',
      async ({ exp, live }) => {
        const audience = `did:key:a-superseded-exp-${exp}`
        const params = { grantor: 'did:key:g-exp-boundary', audience, resource: 'doc:exp-boundary' }
        await store.addDelegationToken(
          delegationToken({ ...params, jti: 'jti-superseded', exp, hlc: hlc(1) }),
        )
        await store.addDelegationToken(
          delegationToken({ ...params, jti: 'jti-active', hlc: hlc(2) }),
        )

        const tokens = await store.listUnrevokedSupersededTokens({ ...params, atTime: 3_000 })
        expect(tokens.map((token) => token.jti)).toEqual(live ? ['jti-superseded'] : [])
      },
    )

    test('delegation tokens still require an expiry', async () => {
      const audience = 'did:key:a-no-exp'
      const { exp: _exp, ...token } = delegationToken({ audience })
      // @ts-expect-error Exercise an invalid row without the required expiry.
      await expect(store.addDelegationToken(token)).rejects.toThrow()
      expect(await store.getHeldTokens({ audience, atTime: 3_000 })).toEqual([])
    })

    test.each([undefined, 40])(
      'held stats and pages match the complete read for mixed authority (maxBytes=%s)',
      async (maxBytes) => {
        const peer = await peer4Identity()
        const audience = peer.id
        const grantor = 'did:key:g-bounded'
        for (const [index, name] of [
          'live',
          'expired',
          'verified',
          'pending',
          'foreign',
          'old',
          'new',
        ].entries()) {
          await store.addDelegationToken(
            delegationToken({
              audience,
              grantor,
              jti: `bounded-${name}`,
              resource: name === 'old' || name === 'new' ? 'doc:replacement' : `doc:${name}`,
              token: `signed-${name}-刻印-😀`,
              exp: name === 'expired' ? 999 : 1_000,
              hlc: hlc(index + 1),
            }),
          )
        }
        await store.addDelegationToken(delegationToken({ audience: 'did:key:other-bounded' }))
        await store.addDelegationToken(
          delegationToken({ audience, grantor, jti: 'bounded-live', resource: 'doc:duplicate' }),
        )
        await store.addDelegationToken(
          delegationToken({ audience, grantor: 'did:key:g-bounded-other', jti: 'bounded-live' }),
        )
        for (const name of ['verified', 'pending', 'foreign']) {
          await store.addRevocation(
            revocation({
              jti: `bounded-${name}`,
              revoker_did: name === 'foreign' ? REVOKER : grantor,
              verified_at: name === 'pending' ? null : 1_000,
            }),
          )
        }
        const params = { audience: peer.longForm, atTime: 1_000 }
        const all = await store.getHeldTokens(params)
        expect(all.map((row) => row.jti).sort()).toEqual([
          'bounded-foreign',
          'bounded-live',
          'bounded-live',
          'bounded-live',
          'bounded-new',
          'bounded-pending',
        ])
        expect(await store.getHeldTokenStats(params)).toEqual({
          count: all.length,
          bytes: all.reduce((sum, row) => sum + Buffer.byteLength(row.token, 'utf8'), 0),
        })
        const paged = []
        let after: string | undefined
        do {
          const page = await store.getHeldTokenPage({ ...params, after, limit: 2, maxBytes })
          expect(page.tokens.length).toBeLessThanOrEqual(2)
          paged.push(...page.tokens)
          after = page.next ?? undefined
        } while (after !== undefined)
        const key = (row: { grantor: string; resource: string; jti: string }) =>
          JSON.stringify([row.grantor, row.resource, row.jti])
        expect(paged.map(key).sort()).toEqual(all.map(key).sort())
        expect(await store.getHeldTokenStats({ audience, atTime: 1_001 })).toEqual({
          count: 2,
          bytes: 28,
        })
        expect(
          await store.getHeldTokenStats({ audience: 'did:key:empty-bounded', atTime: 0 }),
        ).toEqual({ count: 0, bytes: 0 })
        expect(
          await store.getHeldTokenPage({ audience: 'did:key:empty-bounded', atTime: 0, limit: 1 }),
        ).toEqual({ tokens: [], next: null })
      },
    )

    test('held byte pages return the longest ordered prefix and the complete union', async () => {
      const params = { audience: 'did:key:a-byte-union', atTime: 0, limit: 3, maxBytes: 7 }
      for (const [resource, token] of [
        ['a', '刻'],
        ['b', '😀'],
        ['c', '12345'],
        ['d', 'x'],
      ]) {
        await store.addDelegationToken(
          delegationToken({ audience: params.audience, resource, token }),
        )
      }
      const first = await store.getHeldTokenPage(params)
      expect(first.tokens.map((row) => row.resource)).toEqual(['a', 'b'])
      expect(first.next).toBeTypeOf('string')
      const paged = [...first.tokens]
      let after = first.next
      while (after != null) {
        const page = await store.getHeldTokenPage({ ...params, after })
        expect(page.oversized).toBeUndefined()
        expect(
          page.tokens.reduce((sum, row) => sum + Buffer.byteLength(row.token), 0),
        ).toBeLessThanOrEqual(7)
        expect(page.tokens.length).toBeLessThanOrEqual(params.limit)
        paged.push(...page.tokens)
        after = page.next
      }
      const unbounded = await store.getHeldTokenPage({ ...params, maxBytes: undefined })
      const tail = await store.getHeldTokenPage({
        ...params,
        maxBytes: undefined,
        after: unbounded.next ?? undefined,
      })
      expect(paged).toEqual([...unbounded.tokens, ...tail.tokens])
    })

    test('held byte pages never skip or fetch an oversized first body', async () => {
      const params = { audience: 'did:key:a-byte-oversized', atTime: 0, limit: 3, maxBytes: 4 }
      for (const [resource, token] of [
        ['a', 'ok'],
        ['b', '刻'.repeat(100_000)],
        ['c', 'x'],
      ]) {
        await store.addDelegationToken(
          delegationToken({ audience: params.audience, resource, token, jti: resource }),
        )
      }
      const first = await store.getHeldTokenPage(params)
      expect(first.tokens.map((row) => row.resource)).toEqual(['a'])
      if (first.next == null) throw new Error('Expected cursor')
      const start = reads.length
      const blocked = await store.getHeldTokenPage({ ...params, after: first.next })
      expect(blocked).toEqual({
        tokens: [],
        next: first.next,
        oversized: { jti: 'b', bytes: 300_000 },
      })
      const fetched = reads.slice(start)
      expect(fetched.flatMap((query) => query.rows)).toEqual([
        expect.objectContaining({ token: null }),
      ])
      expect(fetched.every((query) => query.parameters.length <= 12)).toBe(true)
      const retry = await store.getHeldTokenPage({
        ...params,
        after: first.next,
        maxBytes: 300_001,
      })
      expect(retry.tokens.map((row) => row.resource)).toEqual(['b', 'c'])
      expect(retry.next).toBeNull()
      const initial = await store.getHeldTokenPage({ ...params, maxBytes: 1 })
      expect(initial).toEqual({ tokens: [], next: null, oversized: { jti: 'a', bytes: 2 } })
    })

    test('held byte pages stay bounded after inserts invalidate stats', async () => {
      const params = { audience: 'did:key:a-byte-stale', atTime: 0, limit: 64, maxBytes: 131_072 }
      expect(await store.getHeldTokenStats(params)).toEqual({ count: 0, bytes: 0 })
      await Promise.all(
        Array.from({ length: 8 }, (_, index) =>
          store.addDelegationToken(
            delegationToken({
              audience: params.audience,
              resource: String(index),
              token: 'x'.repeat(65_536),
            }),
          ),
        ),
      )
      const start = reads.length
      const page = await store.getHeldTokenPage(params)
      const bodies = reads
        .slice(start)
        .flatMap((query) => query.rows)
        .filter((row) => typeof row === 'object' && row != null && 'token' in row)
      expect(bodies).toHaveLength(2)
      expect(page.tokens).toHaveLength(2)
      expect(page.tokens.reduce((sum, row) => sum + Buffer.byteLength(row.token), 0)).toBe(131_072)
      expect(page.next).toBeTypeOf('string')
    })

    test.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1])(
      'held byte pages reject invalid maxBytes %s',
      async (maxBytes) => {
        await expect(
          store.getHeldTokenPage({
            audience: 'did:key:a-byte-invalid',
            atTime: 0,
            limit: 1,
            maxBytes,
          }),
        ).rejects.toThrow(RangeError)
      },
    )

    test('held byte pages accept a safe maximum and preserve empty and cursor validation', async () => {
      const params = {
        audience: 'did:key:a-byte-empty',
        atTime: 0,
        limit: 1,
        maxBytes: Number.MAX_SAFE_INTEGER,
      }
      expect(await store.getHeldTokenPage(params)).toEqual({ tokens: [], next: null })
      await expect(store.getHeldTokenPage({ ...params, after: '{}' })).rejects.toThrow(RangeError)
    })

    test('held keyset pages stay stable with inserts before and after the cursor', async () => {
      const params = { audience: 'did:key:a-keyset', atTime: 1_000, limit: 1 }
      const add = async (resource: string) => {
        await store.addDelegationToken(
          delegationToken({ audience: params.audience, resource, jti: 'reused-jti' }),
        )
      }
      await add('b')
      await add('d')
      const first = await store.getHeldTokenPage(params)
      expect(first.tokens.map((row) => row.resource)).toEqual(['b'])
      expect(first.next).toEqual(expect.any(String))
      await add('a')
      await add('c')
      if (first.next == null) throw new Error('Expected cursor')
      const second = await store.getHeldTokenPage({ ...params, after: first.next })
      expect(second.tokens.map((row) => row.resource)).toEqual(['c'])
      if (second.next == null) throw new Error('Expected cursor')
      const third = await store.getHeldTokenPage({ ...params, after: second.next })
      expect(third.tokens.map((row) => row.resource)).toEqual(['d'])
      expect(third.next).toBeNull()
    })

    test.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 1_001, Number.MAX_SAFE_INTEGER])(
      'held pages reject invalid limit %s',
      async (limit) => {
        await expect(
          store.getHeldTokenPage({ audience: 'did:key:a-limits', atTime: 0, limit }),
        ).rejects.toThrow(RangeError)
      },
    )

    test('held pages accept the maximum and reject malformed cursors', async () => {
      const params = { audience: 'did:key:a-limits', atTime: 0, limit: 1_000 }
      expect(await store.getHeldTokenPage(params)).toEqual({ tokens: [], next: null })
      for (const after of ['', 'invalid', '{}', '[1,2,3]', '["g","r"]']) {
        await expect(store.getHeldTokenPage({ ...params, after })).rejects.toThrow(RangeError)
      }
    })

    test('getHeldTokens excludes expired tokens', async () => {
      const audience = 'did:key:a-exp'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-live',
          grantor: 'did:key:g-live',
          audience,
          resource: 'doc:live',
          exp: 5_000,
        }),
      )
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-dead',
          grantor: 'did:key:g-dead',
          audience,
          resource: 'doc:dead',
          exp: 1_000,
        }),
      )
      const held = await store.getHeldTokens({ audience, atTime: 3_000 })
      expect(held.map((t) => t.jti)).toEqual(['jti-live'])
    })

    test('getHeldTokens excludes verified-revoked but keeps pending-revoked', async () => {
      const audience = 'did:key:a-rev'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-verified-rev',
          grantor: 'did:key:g1',
          audience,
          resource: 'doc:a',
          exp: 2_000_000_000,
        }),
      )
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-pending-rev',
          grantor: 'did:key:g2',
          audience,
          resource: 'doc:b',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-verified-rev',
          revoker_did: 'did:key:g1',
          verified_at: 1_700_000_001,
          cap_exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({ jti: 'jti-pending-rev', revoker_did: 'did:key:g2', verified_at: null }),
      )

      const held = await store.getHeldTokens({ audience, atTime: 1_000 })
      expect(held.map((t) => t.jti).sort()).toEqual(['jti-pending-rev'])
    })

    test('getHeldTokens keeps a token revoked by someone other than its grantor', async () => {
      const audience = 'did:key:a-forged-rev'
      const grantor = 'did:key:g-forged-rev'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-forged-rev',
          grantor,
          audience,
          resource: 'doc:forged-rev',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-forged-rev',
          revoker_did: 'did:key:x-forged-rev',
          verified_at: 1_700_000_040,
          cap_exp: 2_000_000_000,
        }),
      )
      expect((await store.getHeldTokens({ audience, atTime: 1_000 })).map((t) => t.jti)).toEqual([
        'jti-forged-rev',
      ])

      await store.addRevocation(
        revocation({
          jti: 'jti-forged-rev',
          revoker_did: grantor,
          verified_at: 1_700_000_041,
          cap_exp: 2_000_000_000,
        }),
      )
      expect(await store.getHeldTokens({ audience, atTime: 1_000 })).toEqual([])
    })

    test('getHeldTokens returns one row per token however many authors name its jti', async () => {
      const audience = 'did:key:a-dup-rev'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-dup-rev',
          grantor: 'did:key:g-dup-rev',
          audience,
          resource: 'doc:dup-rev',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({ jti: 'jti-dup-rev', revoker_did: 'did:key:x1-dup-rev', verified_at: null }),
      )
      await store.addRevocation(
        revocation({ jti: 'jti-dup-rev', revoker_did: 'did:key:x2-dup-rev', verified_at: null }),
      )

      const held = await store.getHeldTokens({ audience, atTime: 1_000 })
      expect(held.map((t) => t.jti)).toEqual(['jti-dup-rev'])
    })

    test('addRevocation + isRevokedBy reflects verification state', async () => {
      await store.addRevocation(revocation({ jti: 'jti-isrevoked', verified_at: null }))
      expect(await store.isRevokedBy({ jti: 'jti-isrevoked', issuer: REVOKER })).toBe(false)

      await store.addRevocation(
        revocation({
          jti: 'jti-isrevoked',
          verified_at: 1_700_000_002,
          cap_exp: 3_000,
          hlc: hlc(2),
        }),
      )
      expect(await store.isRevokedBy({ jti: 'jti-isrevoked', issuer: REVOKER })).toBe(true)
    })

    test('markRevocationVerified promotes a pending revocation', async () => {
      await store.addRevocation(revocation({ jti: 'jti-mark', verified_at: null }))
      expect(await store.isRevokedBy({ jti: 'jti-mark', issuer: REVOKER })).toBe(false)

      const marked = await store.markRevocationVerified({
        jti: 'jti-mark',
        issuer: REVOKER,
        cap_exp: 4_000,
        verified_at: 1_700_000_003,
      })
      expect(marked).toBe(true)
      expect(await store.isRevokedBy({ jti: 'jti-mark', issuer: REVOKER })).toBe(true)

      const row = await store.getRevocationByIssuer({ jti: 'jti-mark', issuer: REVOKER })
      expect(row?.verified_at).toBe(1_700_000_003)
      expect(row?.cap_exp).toBe(4_000)

      expect(
        await store.markRevocationVerified({
          jti: 'jti-mark',
          issuer: REVOKER,
          cap_exp: 9_999,
          verified_at: 1_700_000_004,
        }),
      ).toBe(false)
    })

    test('markRevocationVerified leaves another author’s pending row alone', async () => {
      const jti = 'jti-mark-scoped'
      const other = 'did:key:x-mark-scoped'
      await store.addRevocation(revocation({ jti, verified_at: null }))
      await store.addRevocation(revocation({ jti, revoker_did: other, verified_at: null }))

      expect(
        await store.markRevocationVerified({
          jti,
          issuer: REVOKER,
          cap_exp: 4_000,
          verified_at: 1_700_000_003,
        }),
      ).toBe(true)
      expect(await store.isRevokedBy({ jti, issuer: REVOKER })).toBe(true)
      expect(await store.isRevokedBy({ jti, issuer: other })).toBe(false)
      expect((await store.getRevocationByIssuer({ jti, issuer: other }))?.verified_at).toBeNull()
    })

    test('getPendingRevocationByIssuer answers for the author it names', async () => {
      const jti = 'jti-pending-by-issuer'
      const other = 'did:key:x-pending-by-issuer'
      await store.addRevocation(
        revocation({ jti, revoker_did: other, revocation_token: 'other-token', verified_at: null }),
      )
      await store.addRevocation(
        revocation({ jti, revocation_token: 'mine-token', verified_at: null }),
      )

      expect(
        (await store.getPendingRevocationByIssuer({ jti, issuer: REVOKER }))?.revocation_token,
      ).toBe('mine-token')
      expect(
        (await store.getPendingRevocationByIssuer({ jti, issuer: other }))?.revocation_token,
      ).toBe('other-token')
      expect(await store.getPendingRevocationByIssuer({ jti, issuer: 'did:key:absent' })).toBeNull()

      await store.markRevocationVerified({ jti, issuer: REVOKER, cap_exp: 4_000 })
      expect(await store.getPendingRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
    })

    test('getHeldRevocations joins verified revocations to locally held caps', async () => {
      const audience = 'did:key:a-held-rev'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-held-rev',
          grantor: 'did:key:g-held-rev',
          audience,
          resource: 'doc:held-rev',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-held-rev',
          revoker_did: 'did:key:g-held-rev',
          verified_at: 1_700_000_005,
          cap_exp: 2_000_000_000,
        }),
      )
      const held = await store.getHeldRevocations({ audience })
      expect(held).toHaveLength(1)
      expect(held[0]).toMatchObject({
        jti: 'jti-held-rev',
        grantor: 'did:key:g-held-rev',
        audience,
        revoker_did: 'did:key:g-held-rev',
        verified_at: 1_700_000_005,
      })

      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-held-pending',
          grantor: 'did:key:g-held-pending',
          audience,
          resource: 'doc:held-pending',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-held-pending',
          revoker_did: 'did:key:g-held-pending',
          verified_at: null,
        }),
      )
      const stillOne = await store.getHeldRevocations({ audience })
      expect(stillOne.map((r) => r.jti)).toEqual(['jti-held-rev'])
    })

    test('purgeExpiredRevocations deletes verified rows whose cap has expired past grace', async () => {
      await store.purgeExpiredRevocations({ graceSeconds: 0 })

      await store.addRevocation(
        revocation({ jti: 'jti-purge-old', verified_at: 1_700_000_006, cap_exp: 1_000 }),
      )
      await store.addRevocation(
        revocation({ jti: 'jti-purge-keep', verified_at: 1_700_000_007, cap_exp: 2_000_000_000 }),
      )
      await store.addRevocation(revocation({ jti: 'jti-purge-pending', verified_at: null }))

      const deleted = await store.purgeExpiredRevocations({ graceSeconds: 0 })
      expect(deleted).toBe(1)
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-purge-old', issuer: REVOKER }),
      ).toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-purge-keep', issuer: REVOKER }),
      ).not.toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-purge-pending', issuer: REVOKER }),
      ).not.toBeNull()
    })

    test('getHeldTokens excludes tokens addressed to a different audience', async () => {
      const mine = 'did:key:a-iso-mine'
      const theirs = 'did:key:a-iso-theirs'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-iso-mine',
          grantor: 'did:key:g-iso',
          audience: mine,
          resource: 'doc:iso-mine',
          exp: 2_000_000_000,
        }),
      )
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-iso-theirs',
          grantor: 'did:key:g-iso',
          audience: theirs,
          resource: 'doc:iso-theirs',
          exp: 2_000_000_000,
        }),
      )
      const held = await store.getHeldTokens({ audience: mine, atTime: 1_000 })
      expect(held.map((t) => t.jti)).toEqual(['jti-iso-mine'])
    })

    test('getHeldRevocations excludes a verified revocation whose cap is held by another audience', async () => {
      const other = 'did:key:a-held-cross-owner'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-held-cross',
          grantor: 'did:key:g-held-cross',
          audience: other,
          resource: 'doc:held-cross',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-held-cross',
          revoker_did: 'did:key:g-held-cross',
          verified_at: 1_700_000_010,
          cap_exp: 2_000_000_000,
        }),
      )
      expect((await store.getHeldRevocations({ audience: other })).map((r) => r.jti)).toEqual([
        'jti-held-cross',
      ])
      const held = await store.getHeldRevocations({ audience: 'did:key:a-held-cross-absent' })
      expect(held).toEqual([])
    })

    test('getHeldRevocations drops a verified revocation with no matching held cap', async () => {
      await store.addRevocation(revocation({ jti: 'jti-orphan-rev', verified_at: 1_700_000_011 }))
      const held = await store.getHeldRevocations({ audience: 'did:key:a-orphan-rev' })
      expect(held.map((r) => r.jti)).not.toContain('jti-orphan-rev')
    })

    test('getHeldRevocations ignores a row whose revoker is not the cap grantor', async () => {
      const audience = 'did:key:a-held-forged'
      const grantor = 'did:key:g-held-forged'
      await store.addDelegationToken(
        delegationToken({
          jti: 'jti-held-forged',
          grantor,
          audience,
          resource: 'doc:held-forged',
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-held-forged',
          revoker_did: 'did:key:x-held-forged',
          verified_at: 1_700_000_012,
          cap_exp: 2_000_000_000,
        }),
      )
      expect(await store.getHeldRevocations({ audience })).toEqual([])

      await store.addRevocation(
        revocation({
          jti: 'jti-held-forged',
          revoker_did: grantor,
          verified_at: 1_700_000_013,
          cap_exp: 2_000_000_000,
        }),
      )
      const held = await store.getHeldRevocations({ audience })
      expect(held).toHaveLength(1)
      expect(held[0]).toMatchObject({ jti: 'jti-held-forged', revoker_did: grantor })
    })

    test.each([
      ['short', (identity: { id: string; longForm: string }) => identity.id],
      ['long', (identity: { id: string; longForm: string }) => identity.longForm],
    ])('getHeldRevocations joins a long-form grantor to a %s-form revoker', async (form, pick) => {
      const grantor = await peer4Identity()
      const audience = `did:key:a-held-peer4-${form}`
      const jti = `jti-held-peer4-${form}`
      const cap = await createCapability({
        signer: grantor,
        payload: {
          sub: grantor.longForm,
          aud: audience,
          act: 'document/write',
          res: `doc:held-peer4-${form}`,
          iat: 1_700_000_020,
          exp: 2_000_000_000,
          jti,
        },
      })
      const record = await createRevocationRecord({ signer: grantor, jti })
      const revokerDID = pick(grantor)
      expect(cap.payload.sub).toBe(grantor.longForm)

      await store.addDelegationToken(
        delegationToken({
          jti,
          grantor: cap.payload.sub,
          audience: cap.payload.aud,
          resource: `doc:held-peer4-${form}`,
          exp: 2_000_000_000,
        }),
      )
      await store.addRevocation(
        revocation({
          jti,
          revoker_did: revokerDID,
          revocation_token: stringifyToken(record),
          verified_at: 1_700_000_021,
          cap_exp: 2_000_000_000,
        }),
      )

      const held = await store.getHeldRevocations({ audience })
      expect(held).toHaveLength(1)
      expect(held[0]).toMatchObject({
        jti,
        grantor: grantor.id,
        revoker_did: grantor.id,
        verified_at: 1_700_000_021,
      })
    })

    test('getPendingRevocationByIssuer folds a long-form issuer onto its own row', async () => {
      const grantor = await peer4Identity()
      const jti = 'jti-peer4-pending-read'
      const other = 'did:key:x-peer4-pending-read'
      await store.addRevocation(
        revocation({ jti, revoker_did: other, revocation_token: 'foreign', verified_at: null }),
      )
      await store.addRevocation(
        revocation({
          jti,
          revoker_did: grantor.id,
          revocation_token: 'genuine',
          verified_at: null,
        }),
      )

      expect(
        (await store.getPendingRevocationByIssuer({ jti, issuer: grantor.longForm }))
          ?.revocation_token,
      ).toBe('genuine')
      expect(
        await store.getPendingRevocationByIssuer({
          jti,
          issuer: 'did:key:y-peer4-pending-read',
        }),
      ).toBeNull()
    })

    test('deletePendingRevocationsFromOtherIssuers spares a long-form issuer’s own row', async () => {
      const grantor = await peer4Identity()
      const jti = 'jti-peer4-delete-scope'
      const other = 'did:key:x-peer4-delete-scope'
      await store.addRevocation(revocation({ jti, revoker_did: other, verified_at: null }))
      await store.addRevocation(revocation({ jti, revoker_did: grantor.id, verified_at: null }))

      expect(
        await store.deletePendingRevocationsFromOtherIssuers({
          jti,
          issuer: grantor.longForm,
        }),
      ).toBe(1)
      expect(await store.getRevocationByIssuer({ jti, issuer: other })).toBeNull()
      expect(await store.getRevocationByIssuer({ jti, issuer: grantor.id })).not.toBeNull()
    })

    test('markRevocationVerified promotes under a long-form issuer', async () => {
      const grantor = await peer4Identity()
      const jti = 'jti-peer4-mark'
      await store.addRevocation(
        revocation({ jti, revoker_did: grantor.id, verified_at: null, hlc: hlc(1) }),
      )

      expect(
        await store.markRevocationVerified({
          jti,
          issuer: grantor.longForm,
          cap_exp: 2_000_000_000,
          verified_at: 1_700_000_050,
        }),
      ).toBe(true)
      expect((await store.getRevocationByIssuer({ jti, issuer: grantor.id }))?.verified_at).toBe(
        1_700_000_050,
      )
      expect(await store.isRevokedBy({ jti, issuer: grantor.longForm })).toBe(true)
    })

    test('deletePendingRevocationsFromOtherIssuers spares a verified row', async () => {
      const jti = 'jti-del-verified'
      const other = 'did:key:x-del-verified'
      await store.addRevocation(
        revocation({ jti, revoker_did: other, verified_at: 1_700_000_020, cap_exp: 2_000_000_000 }),
      )
      expect(await store.deletePendingRevocationsFromOtherIssuers({ jti, issuer: REVOKER })).toBe(0)
      const row = await store.getRevocationByIssuer({ jti, issuer: other })
      expect(row).not.toBeNull()
      expect(row?.verified_at).toBe(1_700_000_020)
    })

    test('deletePendingRevocationsFromOtherIssuers keeps the named issuer’s pending row', async () => {
      const jti = 'jti-del-pending'
      const other = 'did:key:x-del-pending'
      await store.addRevocation(revocation({ jti, revoker_did: other, verified_at: null }))
      await store.addRevocation(revocation({ jti, verified_at: null }))

      expect(await store.deletePendingRevocationsFromOtherIssuers({ jti, issuer: REVOKER })).toBe(1)
      expect(await store.getRevocationByIssuer({ jti, issuer: other })).toBeNull()
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).not.toBeNull()
    })

    test('purgeDeadPendingRevocations retains a pending row until the capability lifetime plus grace', async () => {
      const nowSec = nowSeconds()
      await store.addRevocation(
        revocation({ jti: 'jti-pending-past-7d', revoked_iat: nowSec - 86_400 * 8 }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-pending-past-ttl',
          revoked_iat: nowSec - MAX_CAP_TTL_SECONDS - 86_400,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-pending-past-ttl-grace',
          revoked_iat: nowSec - MAX_CAP_TTL_SECONDS - REVOCATION_GC_VERIFIED_GRACE_SECONDS - 60,
        }),
      )

      await store.purgeDeadPendingRevocations({
        graceSeconds: REVOCATION_GC_VERIFIED_GRACE_SECONDS,
      })

      expect(
        await store.getRevocationByIssuer({ jti: 'jti-pending-past-7d', issuer: REVOKER }),
      ).not.toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-pending-past-ttl', issuer: REVOKER }),
      ).not.toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-pending-past-ttl-grace', issuer: REVOKER }),
      ).toBeNull()
    })

    test('purgeDeadPendingRevocations spares a verified row of the same age', async () => {
      const nowSec = nowSeconds()
      const deadIat = nowSec - MAX_CAP_TTL_SECONDS - REVOCATION_GC_VERIFIED_GRACE_SECONDS - 60
      await store.addRevocation(revocation({ jti: 'jti-purge-pending-twin', revoked_iat: deadIat }))
      await store.addRevocation(
        revocation({
          jti: 'jti-purge-survivor-verified',
          revoked_iat: deadIat,
          verified_at: nowSec - 100,
          cap_exp: nowSec + 100_000,
        }),
      )

      await store.purgeDeadPendingRevocations({
        graceSeconds: REVOCATION_GC_VERIFIED_GRACE_SECONDS,
      })

      expect(
        await store.getRevocationByIssuer({ jti: 'jti-purge-pending-twin', issuer: REVOKER }),
      ).toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-purge-survivor-verified', issuer: REVOKER }),
      ).not.toBeNull()
    })

    test('addRevocation floors a far-future revoked_iat so the row stays reclaimable', async () => {
      const nowSec = nowSeconds()
      const jti = 'jti-future-iat'
      const futureIat = nowSec + 86_400 * 100
      vi.useFakeTimers({ toFake: ['Date'] })
      try {
        vi.setSystemTime(nowSec * 1000)
        await store.addRevocation(revocation({ jti, revoked_iat: futureIat }))

        const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        if (row == null) throw new Error('expected the revocation row')
        expect(row.revoked_iat).toBe(nowSec + MAX_REVOCATION_FUTURE_DRIFT_SECONDS)

        const again = await store.addRevocation(
          revocation({ jti, revoked_iat: futureIat, hlc: hlc(2) }),
        )
        expect(again).toBe(false)
        const after = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        expect(after?.hlc).toBe(hlc(2))
        expect(after?.revoked_iat).toBe(row.revoked_iat)

        vi.setSystemTime(
          (row.revoked_iat + MAX_CAP_TTL_SECONDS + REVOCATION_GC_VERIFIED_GRACE_SECONDS + 1) * 1000,
        )
        await store.purgeDeadPendingRevocations({
          graceSeconds: REVOCATION_GC_VERIFIED_GRACE_SECONDS,
        })
        expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
      } finally {
        vi.useRealTimers()
      }
    })

    test('addRevocation LWW: a stale older-HLC re-store does not un-revoke a verified row', async () => {
      const jti = 'jti-lww-rev'
      await store.addRevocation(
        revocation({ jti, verified_at: 1_700_000_030, cap_exp: 2_000_000_000, hlc: hlc(5) }),
      )
      expect(await store.isRevokedBy({ jti, issuer: REVOKER })).toBe(true)

      const changed = await store.addRevocation(
        revocation({ jti, verified_at: null, cap_exp: null, hlc: hlc(4) }),
      )
      expect(changed).toBe(false)
      const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
      expect(row?.verified_at).toBe(1_700_000_030)
      expect(await store.isRevokedBy({ jti, issuer: REVOKER })).toBe(true)
    })

    test('removeDelegationToken removes a stored token by jti and reports true', async () => {
      await store.addDelegationToken(
        delegationToken({ jti: 'jti-remove', grantor: 'did:key:g-remove' }),
      )
      expect(await store.listDelegationTokensByJTI('jti-remove')).toHaveLength(1)

      expect(await store.removeDelegationToken({ jti: 'jti-remove' })).toBe(true)
      expect(await store.listDelegationTokensByJTI('jti-remove')).toEqual([])
    })

    test('removeDelegationToken reports false for an absent jti', async () => {
      expect(await store.removeDelegationToken({ jti: 'jti-never-existed' })).toBe(false)
    })

    test('removeDelegationToken leaves an unrelated token intact', async () => {
      await store.addDelegationToken(
        delegationToken({ jti: 'jti-keep-a', grantor: 'did:key:g-a', resource: 'doc:a' }),
      )
      await store.addDelegationToken(
        delegationToken({ jti: 'jti-keep-b', grantor: 'did:key:g-b', resource: 'doc:b' }),
      )

      expect(await store.removeDelegationToken({ jti: 'jti-keep-a' })).toBe(true)
      expect(await store.listDelegationTokensByJTI('jti-keep-a')).toEqual([])
      expect(await store.listDelegationTokensByJTI('jti-keep-b')).toHaveLength(1)
    })

    test('purges default the grace', async () => {
      await store.purgeExpiredRevocations({ graceSeconds: 0 })
      await store.purgeDeadPendingRevocations({ graceSeconds: 0 })

      const nowSec = nowSeconds()
      const grace = REVOCATION_GC_VERIFIED_GRACE_SECONDS
      await store.addRevocation(
        revocation({
          jti: 'jti-default-verified-dead',
          verified_at: nowSec,
          cap_exp: nowSec - grace - 1,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-default-verified-kept',
          verified_at: nowSec,
          cap_exp: nowSec - grace + 60,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-default-pending-dead',
          revoked_iat: nowSec - MAX_CAP_TTL_SECONDS - grace - 1,
        }),
      )
      await store.addRevocation(
        revocation({
          jti: 'jti-default-pending-kept',
          revoked_iat: nowSec - MAX_CAP_TTL_SECONDS - grace + 60,
        }),
      )

      const expired = await store.purgeExpiredRevocations()
      expect(typeof expired).toBe('number')
      expect(expired).toBe(1)
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-default-verified-dead', issuer: REVOKER }),
      ).toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-default-verified-kept', issuer: REVOKER }),
      ).not.toBeNull()

      const pending = await store.purgeDeadPendingRevocations()
      expect(typeof pending).toBe('number')
      expect(pending).toBe(1)
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-default-pending-dead', issuer: REVOKER }),
      ).toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: 'jti-default-pending-kept', issuer: REVOKER }),
      ).not.toBeNull()
    })

    test('pending purge boundary', async () => {
      const jti = 'jti-pending-boundary'
      const revokedIat = nowSeconds()
      await store.addRevocation(revocation({ jti, revoked_iat: revokedIat }))
      const boundary = revokedIat + MAX_CAP_TTL_SECONDS + REVOCATION_GC_VERIFIED_GRACE_SECONDS

      vi.useFakeTimers({ toFake: ['Date'] })
      try {
        vi.setSystemTime(boundary * 1000)
        await store.purgeDeadPendingRevocations()
        expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).not.toBeNull()

        vi.setSystemTime((boundary + 1) * 1000)
        await store.purgeDeadPendingRevocations()
        expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
      } finally {
        vi.useRealTimers()
      }
    })

    test('future revoked_iat is floored on write', async () => {
      const jti = 'jti-future-floor'
      const nowSec = nowSeconds()
      vi.useFakeTimers({ toFake: ['Date'] })
      try {
        vi.setSystemTime(nowSec * 1000)
        await store.addRevocation(
          revocation({ jti, revoked_iat: nowSec + 10 * MAX_REVOCATION_FUTURE_DRIFT_SECONDS }),
        )
        const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        if (row == null) throw new Error('expected the revocation row')
        expect(row.revoked_iat).toBeLessThanOrEqual(nowSec + MAX_REVOCATION_FUTURE_DRIFT_SECONDS)

        vi.setSystemTime(
          (row.revoked_iat + MAX_CAP_TTL_SECONDS + REVOCATION_GC_VERIFIED_GRACE_SECONDS + 1) * 1000,
        )
        await store.purgeDeadPendingRevocations()
        expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
      } finally {
        vi.useRealTimers()
      }
    })

    test('writes join an enclosing transaction', async () => {
      const token = delegationToken({
        jti: 'jti-tx',
        grantor: 'did:key:g-tx',
        audience: 'did:key:a-tx',
      })
      const failure = new Error('roll back')
      await expect(
        db.withTransaction(async (tx) => {
          const txStore = await getDelegationStore(tx)
          expect(await txStore.addDelegationToken(token)).toBe(true)
          expect(await txStore.addRevocation(revocation({ jti: 'jti-tx' }))).toBe(true)
          throw failure
        }),
      ).rejects.toBe(failure)

      expect(
        await store.getDelegationTokens({ grantor: 'did:key:g-tx', audience: 'did:key:a-tx' }),
      ).toEqual([])
      expect(await store.listRevocations('jti-tx')).toEqual([])
    })

    test('no implicit purge on insert', async () => {
      const jti = 'jti-no-implicit-purge'
      await store.addRevocation(revocation({ jti, verified_at: 1_700_000_060, cap_exp: 1_000 }))
      for (let i = 0; i < 300; i++) {
        await store.addDelegationToken(
          delegationToken({
            jti: `jti-implicit-${i}`,
            grantor: 'did:key:g-implicit',
            audience: 'did:key:a-implicit',
            resource: `doc:implicit-${i}`,
          }),
        )
      }
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).not.toBeNull()
    })

    test.each(TIE_BREAK_PAIRS)(
      'hlc tie-break agrees between SQL and JS (%s vs %s)',
      async (first, second) => {
        const [lower, higher] = stamp(first) < stamp(second) ? [first, second] : [second, first]
        const key = `${lower}-${higher}`

        const ascending = { grantor: `did:key:g-asc-${key}`, audience: 'did:key:a-tie' }
        await store.addDelegationToken(
          delegationToken({ ...ascending, token: 'lower', hlc: stamp(lower) }),
        )
        expect(
          await store.addDelegationToken(
            delegationToken({ ...ascending, token: 'higher', hlc: stamp(higher) }),
          ),
        ).toBe(true)
        const ascRows = await store.getDelegationTokens(ascending)
        expect(ascRows.map((row) => [row.token, row.hlc])).toEqual([['higher', stamp(higher)]])

        const descending = { grantor: `did:key:g-desc-${key}`, audience: 'did:key:a-tie' }
        await store.addDelegationToken(
          delegationToken({ ...descending, token: 'higher', hlc: stamp(higher) }),
        )
        expect(
          await store.addDelegationToken(
            delegationToken({ ...descending, token: 'lower', hlc: stamp(lower) }),
          ),
        ).toBe(false)
        const descRows = await store.getDelegationTokens(descending)
        expect(descRows.map((row) => [row.token, row.hlc])).toEqual([['higher', stamp(higher)]])

        const jti = `jti-tie-${key}`
        await store.addRevocation(
          revocation({ jti, revocation_token: 'higher', hlc: stamp(higher) }),
        )
        expect(
          await store.addRevocation(
            revocation({ jti, revocation_token: 'lower', hlc: stamp(lower) }),
          ),
        ).toBe(false)
        const rev = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        expect([rev?.revocation_token, rev?.hlc]).toEqual(['higher', stamp(higher)])
      },
    )
  })

  describe('explicit atTime', () => {
    let db: HozonDB
    let store: DelegationStoreAPI

    beforeAll(async () => {
      const adapter = await harness.createAdapter()
      db = new HozonDB({ adapter, tablePrefix })
      db.register(delegationStoreDefinition)
      store = await getDelegationStore(db)
    })

    afterAll(async () => {
      await db?.close()
    })

    test.each([1_700_000_000, 1_700_000_000.9, 0])(
      'clamps revocation time using atTime %s',
      async (atTime) => {
        const jti = `explicit-clamp-${atTime}`
        await store.addRevocation({
          ...revocation({ jti, revoked_iat: 5_000_000_000 }),
          atTime,
        })
        const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        expect(row?.revoked_iat).toBe(Math.floor(atTime) + MAX_REVOCATION_FUTURE_DRIFT_SECONDS)
      },
    )

    test.each([1_700_000_000, 1_700_000_000.9, 0])(
      'verifies a revocation atTime %s',
      async (atTime) => {
        const jti = `explicit-verify-${atTime}`
        await store.addRevocation(revocation({ jti }))
        await store.markRevocationVerified({ jti, issuer: REVOKER, cap_exp: 5_000_000_000, atTime })
        const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
        expect(row?.verified_at).toBe(Math.floor(atTime))
      },
    )

    test('verified_at takes precedence over atTime', async () => {
      const jti = 'explicit-verified-precedence'
      await store.addRevocation(revocation({ jti }))
      await store.markRevocationVerified({
        jti,
        issuer: REVOKER,
        cap_exp: 5_000_000_000,
        verified_at: 0,
        atTime: 1_700_000_000,
      })
      const row = await store.getRevocationByIssuer({ jti, issuer: REVOKER })
      expect(row?.verified_at).toBe(0)
    })

    test('purges expired revocations using atTime and the strict boundary', async () => {
      const jti = 'explicit-expired'
      const atTime = 1_700_000_000
      await store.addRevocation(revocation({ jti, verified_at: atTime, cap_exp: atTime }))
      await store.purgeExpiredRevocations({ atTime: 0, graceSeconds: 0 })
      await store.purgeExpiredRevocations({ atTime: atTime + 0.9, graceSeconds: 0 })
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).not.toBeNull()
      await store.purgeExpiredRevocations({ atTime: atTime + 1, graceSeconds: 0 })
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
    })

    test('purges pending revocations using atTime and the strict boundary', async () => {
      const jti = 'explicit-pending'
      const atTime = 1_700_000_000
      await store.addRevocation(revocation({ jti, revoked_iat: atTime - MAX_CAP_TTL_SECONDS }))
      await store.purgeDeadPendingRevocations({ atTime: 0, graceSeconds: 0 })
      await store.purgeDeadPendingRevocations({ atTime: atTime + 0.9, graceSeconds: 0 })
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).not.toBeNull()
      await store.purgeDeadPendingRevocations({ atTime: atTime + 1, graceSeconds: 0 })
      expect(await store.getRevocationByIssuer({ jti, issuer: REVOKER })).toBeNull()
    })
  })

  describe('migrated schema', () => {
    let provider: HozonDB
    let adapter: Adapter
    let raw: Kysely<DelegationStoreTables>
    let db: Kysely<DelegationStoreTables>
    let store: DelegationStoreAPI

    beforeAll(async () => {
      adapter = await harness.createAdapter()
      raw = new Kysely<DelegationStoreTables>({ dialect: adapter.dialect })
      const plugin = new TablePrefixPlugin(prefix)
      const migrations = getDelegationMigrations({
        tablePrefix: prefix,
        kind: adapter.kind,
        types: adapter.types,
        functions: adapter.functions,
      })
      const prefixed: Record<string, Migration> = Object.fromEntries(
        Object.entries(migrations).map(([name, migration]) => {
          return [name, { up: (kysely) => migration.up(kysely.withPlugin(plugin)) }]
        }),
      )

      const applied = await new Migrator({
        db: raw,
        provider: { getMigrations: () => Promise.resolve(prefixed) },
        migrationTableName: `${prefix}_delegation_migration`,
        migrationLockTableName: `${prefix}_delegation_migration_lock`,
      }).migrateToLatest()
      if (applied.error != null) {
        throw applied.error
      }

      db = raw.withPlugin(plugin)
      provider = new HozonDB({ adapter, tablePrefix })
      provider.register(delegationStoreDefinition)
      store = await getDelegationStore(provider)
    }, 120_000)

    afterAll(async () => {
      await provider?.close()
      await raw?.destroy()
    })

    async function countRevocations(): Promise<number> {
      const row = await db
        .selectFrom('revoked_capabilities')
        .select((eb) => eb.fn.countAll().as('count'))
        .executeTakeFirstOrThrow()
      return Number(row.count)
    }

    test('the secondary indexes are created under prefixed names', async () => {
      expect(await indexNames(raw, adapter.kind, `${prefix}_delegation_tokens`)).toEqual(
        expect.arrayContaining([
          `${prefix}_delegation_tokens_grantor_audience_idx`,
          `${prefix}_delegation_tokens_audience_exp_idx`,
          `${prefix}_delegation_tokens_jti_idx`,
          `${prefix}_delegation_tokens_active_key_idx`,
        ]),
      )
      expect(await indexNames(raw, adapter.kind, `${prefix}_revoked_capabilities`)).toContain(
        `${prefix}_revoked_capabilities_verified_cap_exp_idx`,
      )
    })

    test('a forged higher-HLC revocation from another revoker inserts alongside', async () => {
      const jti = 'jti-two-revokers'
      const grantor = 'did:key:g-two'
      const forger = 'did:key:x-two'

      expect(
        await store.addRevocation(
          revocation({
            jti,
            revoker_did: grantor,
            revocation_token: 'grantor-token',
            verified_at: 1_700_000_600,
            cap_exp: 5_000_000_000,
            hlc: hlc(5),
          }),
        ),
      ).toBe(true)
      expect(
        await store.addRevocation(
          revocation({
            jti,
            revoker_did: forger,
            revocation_token: 'forged-token',
            verified_at: null,
            hlc: hlc(9),
          }),
        ),
      ).toBe(true)

      const rows = await db
        .selectFrom('revoked_capabilities')
        .selectAll()
        .where('jti', '=', jti)
        .orderBy('revoker_did')
        .execute()
      expect(
        rows.map((row) => {
          return {
            revoker_did: row.revoker_did,
            revocation_token: row.revocation_token,
            verified_at: row.verified_at,
            hlc: row.hlc,
          }
        }),
      ).toEqual([
        {
          revoker_did: grantor,
          revocation_token: 'grantor-token',
          verified_at: 1_700_000_600,
          hlc: hlc(5),
        },
        { revoker_did: forger, revocation_token: 'forged-token', verified_at: null, hlc: hlc(9) },
      ])
    })

    test('same-author LWW still arbitrates in place', async () => {
      const jti = 'jti-same-author-lww'
      const revoker = 'did:key:g-lww-author'
      const other = 'did:key:x-lww-author'

      await store.addRevocation(
        revocation({ jti, revoker_did: revoker, revocation_token: 'v1', hlc: hlc(5) }),
      )
      await store.addRevocation(
        revocation({ jti, revoker_did: other, revocation_token: 'other', hlc: hlc(99) }),
      )

      expect(
        await store.addRevocation(
          revocation({ jti, revoker_did: revoker, revocation_token: 'v0', hlc: hlc(4) }),
        ),
      ).toBe(false)
      expect(
        await store.addRevocation(
          revocation({ jti, revoker_did: revoker, revocation_token: 'v2', hlc: hlc(6) }),
        ),
      ).toBe(true)

      const mine = await db
        .selectFrom('revoked_capabilities')
        .selectAll()
        .where('jti', '=', jti)
        .where('revoker_did', '=', revoker)
        .execute()
      expect(mine).toHaveLength(1)
      expect(mine[0]?.revocation_token).toBe('v2')
      expect(mine[0]?.hlc).toBe(hlc(6))
    })

    test('each author’s row is reachable by name once two rows share a jti', async () => {
      const jti = 'jti-ambiguous-read'
      const first = 'did:key:b-ambiguous'
      const second = 'did:key:a-ambiguous'
      await store.addRevocation(
        revocation({ jti, revoker_did: first, revocation_token: 'first-token', hlc: hlc(1) }),
      )
      await store.addRevocation(
        revocation({ jti, revoker_did: second, revocation_token: 'second-token', hlc: hlc(2) }),
      )

      expect((await store.listRevocations(jti)).map((row) => row.revoker_did)).toEqual([
        second,
        first,
      ])
      expect((await store.getRevocationByIssuer({ jti, issuer: first }))?.revocation_token).toBe(
        'first-token',
      )
      expect((await store.getRevocationByIssuer({ jti, issuer: second }))?.revocation_token).toBe(
        'second-token',
      )
      expect(await store.getRevocationByIssuer({ jti, issuer: 'did:key:c-ambiguous' })).toBeNull()
    })

    test.each([
      -1,
      0.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      Number.MAX_SAFE_INTEGER + 1,
    ])('graceSeconds guard rejects %s', async (graceSeconds) => {
      const nowSec = nowSeconds()
      await store.addRevocation(
        revocation({
          jti: 'jti-guard-verified',
          verified_at: nowSec,
          cap_exp: nowSec - 60,
        }),
      )
      await store.addRevocation(
        revocation({ jti: 'jti-guard-pending', revoked_iat: nowSec - MAX_CAP_TTL_SECONDS - 60 }),
      )
      const before = await countRevocations()

      await expect(store.purgeExpiredRevocations({ graceSeconds })).rejects.toThrow(RangeError)
      await expect(store.purgeDeadPendingRevocations({ graceSeconds })).rejects.toThrow(RangeError)
      expect(await countRevocations()).toBe(before)
    })
  })
}
