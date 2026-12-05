import { HozonDB } from '@hozon/db'
import { HLC } from '@sozai/hlc'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'

import {
  type DelegationStoreAPI,
  type DelegationStoreAPIInstallDelegationTokensParams,
  type DelegationStoreAPIRevokeDelegationTokensParams,
  delegationStoreDefinition,
  getDelegationStore,
} from '../src/index.js'
import type { StoreHarness } from './cases.js'

const harnessURL = new URL('../../../tests/integration/src/backends.ts', import.meta.url).href
const { backends } = (await import(harnessURL)) as { backends(): Array<StoreHarness> }
const grantor = 'did:key:grantor'
const audience = 'did:key:audience'
const floor = HLC.serialize({ wallTime: 2_000_000_000_000, counter: 10, nodeID: 'z' })

function installParams(name: string): DelegationStoreAPIInstallDelegationTokensParams {
  return {
    grantor: `${grantor}-${name}`,
    audience,
    nodeID: 'node',
    atTime: 100,
    now: () => 1_000,
    tokens: ['first', 'second'].map((suffix) => ({
      jti: `${name}-${suffix}`,
      grantor: `${grantor}-${name}`,
      audience,
      resource: 'doc:1',
      token: `signed-${suffix}`,
      act: 'write',
      exp: 5_000,
    })),
  }
}

function revokeParams(name: string): DelegationStoreAPIRevokeDelegationTokensParams {
  const params = installParams(name)
  return {
    grantor: params.grantor,
    audience,
    nodeID: params.nodeID,
    atTime: params.atTime,
    now: params.now,
    revocations: params.tokens.map((token) => ({
      jti: token.jti,
      revoker_did: params.grantor,
      revoked_iat: 100,
      revocation_token: `signed-revocation-${token.jti}`,
      verified_at: 100,
      cap_exp: token.exp,
    })),
  }
}

function failingClock(): () => number {
  let calls = 0
  return () => {
    if (++calls === 2) throw new Error('clock failure')
    return 1_000
  }
}

describe.each(backends())('delegation batches ($name)', (backend) => {
  let db: HozonDB
  let store: DelegationStoreAPI

  beforeAll(async () => {
    db = new HozonDB({ adapter: await backend.createAdapter() })
    db.register(delegationStoreDefinition)
    store = await getDelegationStore(db)
  })

  afterAll(async () => {
    await db?.close()
    await backend.cleanup()
  })

  test('install stamps above active and superseded rows and preserves replacement semantics', async () => {
    const params = installParams('floor')
    const token = params.tokens[0]
    if (token == null) throw new Error('missing fixture')
    await store.addDelegationToken({ ...token, jti: 'prior', hlc: floor })
    expect(await store.installDelegationTokens(params)).toEqual([true, true])
    const first = await store.getDelegationTokenByGrantorJTI(token)
    const second = await store.getDelegationTokenByGrantorJTI({
      grantor: params.grantor,
      jti: 'floor-second',
    })
    expect((first?.hlc ?? '') > floor).toBe(true)
    expect((second?.hlc ?? '') > (first?.hlc ?? '')).toBe(true)
    expect(first?.superseded).toBe(1)
    expect((await store.getDelegationTokens(params)).map((row) => row.jti)).toEqual([
      'floor-second',
    ])
    await store.installDelegationTokens({ ...params, now: () => 0, tokens: [token] })
    expect(
      ((await store.getDelegationTokenByGrantorJTI(token))?.hlc ?? '') > (second?.hlc ?? ''),
    ).toBe(true)
  })

  test('install observes floors from other resources and superseded sync rows', async () => {
    const params = installParams('sync-floor')
    const token = params.tokens[0]
    if (token == null) throw new Error('missing fixture')
    const synced = new HozonDB({ adapter: await backend.createAdapter() })
    synced.register({
      ...delegationStoreDefinition,
      createAPI: (raw, adapter, context) => {
        const api = delegationStoreDefinition.createAPI(raw, adapter, context)
        return Object.assign(api, {
          seed: async () => {
            await raw
              .insertInto('delegation_tokens')
              .values({
                ...token,
                jti: 'synced-superseded',
                resource: 'doc:other',
                superseded: 1,
                hlc: floor,
              })
              .execute()
          },
        })
      },
    })
    try {
      const target = (await synced.getStore('delegation')) as DelegationStoreAPI & {
        seed(): Promise<void>
      }
      await target.seed()
      await target.installDelegationTokens(params)
      const rows = await target.getDelegationTokens(params)
      expect(rows).toHaveLength(1)
      expect((rows[0]?.hlc ?? '') > floor).toBe(true)
    } finally {
      await synced.close()
    }
  })

  test('concurrent installs with the same node and frozen clock have distinct HLCs', async () => {
    const params = installParams('concurrent')
    const token = params.tokens[0]
    if (token == null) throw new Error('missing fixture')
    const tokens = Array.from({ length: 8 }, (_, i) => ({ ...token, jti: `concurrent-${i}` }))
    await Promise.all(
      tokens.map((token) => store.installDelegationTokens({ ...params, tokens: [token] })),
    )
    const rows = await Promise.all(
      tokens.map((token) => store.getDelegationTokenByGrantorJTI(token)),
    )
    const stamps = rows.map((row) => row?.hlc)
    expect(new Set(stamps).size).toBe(tokens.length)
    expect((await store.getDelegationTokens(params))[0]?.hlc).toBe(stamps.sort().at(-1))
  })

  test('install rolls back a failure after the first write', async () => {
    const params = installParams('rollback')
    await expect(store.installDelegationTokens({ ...params, now: failingClock() })).rejects.toThrow(
      'clock failure',
    )
    for (const token of params.tokens)
      expect(await store.getDelegationTokenByGrantorJTI(token)).toBeNull()
  })

  test('revoke stamps above prior revocations across audiences and removes only matching tokens', async () => {
    const params = revokeParams('revoke')
    const first = params.revocations[0]
    if (first == null) throw new Error('missing fixture')
    await store.installDelegationTokens(installParams('revoke'))
    await store.addRevocation({ ...first, hlc: floor })
    const other = installParams('other').tokens[0]
    if (other == null) throw new Error('missing fixture')
    await store.addDelegationToken({ ...other, jti: first.jti, hlc: floor })
    expect(await store.revokeDelegationTokens(params)).toEqual([false, true])
    const rows = await Promise.all(
      params.revocations.map((record) =>
        store.getRevocationByIssuer({ jti: record.jti, issuer: params.grantor }),
      ),
    )
    expect((rows[0]?.hlc ?? '') > floor).toBe(true)
    expect((rows[1]?.hlc ?? '') > (rows[0]?.hlc ?? '')).toBe(true)
    expect(await store.getDelegationTokens(params)).toEqual([])
    expect(await store.listDelegationTokensByJTI(first.jti)).toHaveLength(1)
    await store.revokeDelegationTokens({
      ...params,
      audience: 'did:key:other',
      now: () => 0,
      revocations: [first],
    })
    expect(
      ((await store.getRevocationByIssuer({ jti: first.jti, issuer: params.grantor }))?.hlc ?? '') >
        (rows[1]?.hlc ?? ''),
    ).toBe(true)
  })

  test('revoke rolls back removals and revocations on a mid-batch failure', async () => {
    const params = revokeParams('revoke-rollback')
    await store.installDelegationTokens(installParams('revoke-rollback'))
    await expect(store.revokeDelegationTokens({ ...params, now: failingClock() })).rejects.toThrow(
      'clock failure',
    )
    expect(await store.getDelegationTokens(params)).toHaveLength(1)
    for (const record of params.revocations) {
      expect(
        await store.getDelegationTokenByGrantorJTI({ grantor: params.grantor, jti: record.jti }),
      ).not.toBeNull()
      expect(
        await store.getRevocationByIssuer({ jti: record.jti, issuer: params.grantor }),
      ).toBeNull()
    }
  })
})
