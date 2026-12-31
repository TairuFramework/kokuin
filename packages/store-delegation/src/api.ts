import type { Adapter } from '@hozon/adapter'
import { type Kysely, type StoreContext, sql, withKeyLock, withStoreTransaction } from '@hozon/db'
import { normalizeDID } from '@kokuin/token'
import { HLC } from '@sozai/hlc'

import type {
  DelegationStoreTables,
  DelegationToken,
  HeldRevocation,
  InsertDelegationToken,
  InsertRevokedCapability,
  RevokedCapability,
} from './tables.js'

export type PurgeParams = {
  graceSeconds?: number
  atTime?: number
}

export type HeldTokenStats = { count: number; bytes: number }

export type HeldTokenPageOversized = { jti: string; bytes: number }

export type HeldTokenPage = {
  tokens: Array<DelegationToken>
  next: string | null
  oversized?: HeldTokenPageOversized
}

export const MAX_HELD_TOKEN_PAGE_SIZE = 1_000

export type DelegationStoreAPIInstallDelegationTokensParams = {
  grantor: string
  audience: string
  nodeID: string
  atTime: number
  now?: () => number
  tokens: Array<Omit<DelegationStoreAPIAddDelegationTokenParams, 'hlc'>>
}

export type DelegationStoreAPIRevokeDelegationTokensParams = {
  grantor: string
  audience: string
  nodeID: string
  atTime: number
  now?: () => number
  revocations: Array<Omit<DelegationStoreAPIAddRevocationParams, 'hlc'>>
}

export type DelegationStoreAPI = {
  installDelegationTokens(
    params: DelegationStoreAPIInstallDelegationTokensParams,
  ): Promise<Array<boolean>>
  revokeDelegationTokens(
    params: DelegationStoreAPIRevokeDelegationTokensParams,
  ): Promise<Array<boolean>>
  addDelegationToken(token: DelegationStoreAPIAddDelegationTokenParams): Promise<boolean>
  getDelegationTokens(params: {
    grantor: string
    audience: string
  }): Promise<Array<DelegationToken>>
  getHeldTokens(params: { audience: string; atTime: number }): Promise<Array<DelegationToken>>
  getHeldTokenStats(params: { audience: string; atTime: number }): Promise<HeldTokenStats>
  getHeldTokenPage(params: {
    audience: string
    atTime: number
    after?: string
    limit: number
    maxBytes?: number
  }): Promise<HeldTokenPage>
  listIssuedTokens(grantor: string): Promise<Array<DelegationToken>>
  listUnrevokedSupersededTokens(params: {
    grantor: string
    audience: string
    resource: string
    atTime: number
  }): Promise<Array<DelegationToken>>
  getDelegationTokenByGrantorJTI(params: {
    jti: string
    grantor: string
  }): Promise<DelegationToken | null>
  listDelegationTokensByJTI(jti: string): Promise<Array<DelegationToken>>
  removeDelegationToken(params: { jti: string }): Promise<boolean>

  addRevocation(input: DelegationStoreAPIAddRevocationParams): Promise<boolean>
  getRevocationByIssuer(
    params: DelegationStoreAPIGetRevocationByIssuerParams,
  ): Promise<RevokedCapability | null>
  listRevocations(jti: string): Promise<Array<RevokedCapability>>
  isRevokedBy(params: DelegationStoreAPIIsRevokedByParams): Promise<boolean>
  getHeldRevocations(params: { audience: string }): Promise<Array<HeldRevocation>>
  markRevocationVerified(params: DelegationStoreAPIMarkRevocationVerifiedParams): Promise<boolean>
  getPendingRevocationByIssuer(
    params: DelegationStoreAPIGetPendingRevocationByIssuerParams,
  ): Promise<RevokedCapability | null>
  deletePendingRevocationsFromOtherIssuers(
    params: DelegationStoreAPIDeletePendingRevocationsFromOtherIssuersParams,
  ): Promise<number>
  purgeExpiredRevocations(params?: PurgeParams): Promise<number>
  purgeDeadPendingRevocations(params?: PurgeParams): Promise<number>
}

export const MAX_CAP_TTL_SECONDS = 2_592_000

export const REVOCATION_GC_VERIFIED_GRACE_SECONDS = 86_400 * 30

export const MAX_REVOCATION_FUTURE_DRIFT_SECONDS = 3_600

function now(): number {
  return Date.now()
}

function nowSeconds(): number {
  return Math.floor(now() / 1000)
}

function resolveGraceSeconds(params?: PurgeParams): number {
  const grace = params?.graceSeconds ?? REVOCATION_GC_VERIFIED_GRACE_SECONDS
  if (!(Number.isSafeInteger(grace) && grace >= 0)) {
    throw new RangeError(`graceSeconds must be a non-negative safe integer, got ${grace}`)
  }
  return grace
}

const storeDatabases = new WeakMap<DelegationStoreAPI, Kysely<DelegationStoreTables>>()

export type CreateDelegationStoreParams = {
  db: Kysely<DelegationStoreTables>
  adapter: Adapter
  context: StoreContext
}

export function createDelegationStore({
  context,
  adapter,
  db,
}: CreateDelegationStoreParams): DelegationStoreAPI {
  function heldTokens(params: { audience: string; atTime: number }) {
    return db
      .selectFrom('delegation_tokens')
      .leftJoin('revoked_capabilities', (join) => {
        return join
          .onRef('revoked_capabilities.jti', '=', 'delegation_tokens.jti')
          .onRef('revoked_capabilities.revoker_did', '=', 'delegation_tokens.grantor')
      })
      .where('audience', '=', normalizeDID(params.audience))
      .where('delegation_tokens.superseded', '=', 0)
      .where('exp', '>=', params.atTime)
      .where((eb) => {
        return eb.or([
          eb('revoked_capabilities.jti', 'is', null),
          eb('revoked_capabilities.verified_at', 'is', null),
        ])
      })
  }

  function heldTokensAfter(params: { audience: string; atTime: number }, after?: string) {
    const query = heldTokens(params)
    if (after === undefined) return query
    let key: unknown
    try {
      key = JSON.parse(after)
    } catch (cause) {
      throw new RangeError('Invalid held-token cursor', { cause })
    }
    if (
      !Array.isArray(key) ||
      key.length !== 3 ||
      !key.every((value) => typeof value === 'string')
    ) {
      throw new RangeError('Invalid held-token cursor')
    }
    const [grantor, resource, jti] = key as [string, string, string]
    return query.where((eb) =>
      eb.or([
        eb('delegation_tokens.grantor', '>', grantor),
        eb.and([
          eb('delegation_tokens.grantor', '=', grantor),
          eb('delegation_tokens.resource', '>', resource),
        ]),
        eb.and([
          eb('delegation_tokens.grantor', '=', grantor),
          eb('delegation_tokens.resource', '=', resource),
          eb('delegation_tokens.jti', '>', jti),
        ]),
      ]),
    )
  }

  function tokenBytes() {
    const token = sql.ref('delegation_tokens.token')
    return adapter.kind === 'postgres'
      ? sql<number | string>`octet_length(convert_to(${token}, 'UTF8'))`
      : sql<number | string>`length(cast(${token} as blob))`
  }

  const api: DelegationStoreAPI = {
    async installDelegationTokens(params) {
      const grantor = normalizeDID(params.grantor)
      const audience = normalizeDID(params.audience)
      return await withKeyLock({
        provider: context.provider,
        table: 'delegation_tokens',
        key: [grantor, audience],
        fn: async (tx) => {
          const store = (await tx.getStore('delegation')) as DelegationStoreAPI
          const trx = storeDatabases.get(store)
          if (trx == null) throw new Error('Delegation store database is unavailable')
          const floor = await trx
            .selectFrom('delegation_tokens')
            .select((eb) => eb.fn.max('hlc').as('hlc'))
            .where('grantor', '=', grantor)
            .where('audience', '=', audience)
            .executeTakeFirst()
          const clock = new HLC({ nodeID: params.nodeID, now: params.now })
          if (floor?.hlc != null) clock.receive(HLC.parse(floor.hlc))
          const changed: Array<boolean> = []
          for (const token of params.tokens) {
            if (
              normalizeDID(token.grantor) !== grantor ||
              normalizeDID(token.audience) !== audience
            ) {
              throw new Error('Delegation token does not match the batch grantor and audience')
            }
            changed.push(
              await store.addDelegationToken({
                ...token,
                hlc: HLC.serialize(clock.now()),
                atTime: params.atTime,
              }),
            )
          }
          return changed
        },
      })
    },

    async revokeDelegationTokens(params) {
      const grantor = normalizeDID(params.grantor)
      const audience = normalizeDID(params.audience)
      return await withKeyLock({
        provider: context.provider,
        table: 'delegation_tokens',
        key: [grantor, audience],
        fn: async (tx) => {
          return await withKeyLock({
            provider: tx,
            table: 'revoked_capabilities',
            key: [grantor],
            fn: async (locked) => {
              const store = (await locked.getStore('delegation')) as DelegationStoreAPI
              const trx = storeDatabases.get(store)
              if (trx == null) throw new Error('Delegation store database is unavailable')
              const floor = await trx
                .selectFrom('revoked_capabilities')
                .select((eb) => eb.fn.max('hlc').as('hlc'))
                .where('revoker_did', '=', grantor)
                .executeTakeFirst()
              const clock = new HLC({ nodeID: params.nodeID, now: params.now })
              if (floor?.hlc != null) clock.receive(HLC.parse(floor.hlc))
              const changed: Array<boolean> = []
              for (const revocation of params.revocations) {
                if (normalizeDID(revocation.revoker_did) !== grantor) {
                  throw new Error('Revocation does not match the batch grantor')
                }
                await trx
                  .deleteFrom('delegation_tokens')
                  .where('grantor', '=', grantor)
                  .where('audience', '=', audience)
                  .where('jti', '=', revocation.jti)
                  .execute()
                changed.push(
                  await store.addRevocation({
                    ...revocation,
                    hlc: HLC.serialize(clock.now()),
                    atTime: params.atTime,
                  }),
                )
              }
              return changed
            },
          })
        },
      })
    },
    async addDelegationToken(token: DelegationStoreAPIAddDelegationTokenParams): Promise<boolean> {
      const grantor = normalizeDID(token.grantor)
      const audience = normalizeDID(token.audience)
      const key = { grantor, audience, resource: token.resource }
      return await withKeyLock({
        provider: context.provider,
        table: 'delegation_tokens',
        key: [grantor, audience, token.resource],
        fn: async (tx) => {
          const store = (await tx.getStore('delegation')) as DelegationStoreAPI
          const trx = storeDatabases.get(store)
          if (trx == null) throw new Error('Delegation store database is unavailable')
          const existing = await trx
            .selectFrom('delegation_tokens')
            .select(['jti', 'token', 'act', 'exp', 'hlc'])
            .where('grantor', '=', grantor)
            .where('audience', '=', audience)
            .where('resource', '=', token.resource)
            .where('superseded', '=', 0)
            .executeTakeFirst()
          if (existing != null && token.hlc <= existing.hlc) {
            await trx
              .insertInto('delegation_tokens')
              .values({
                ...key,
                jti: token.jti,
                token: token.token,
                act: token.act,
                exp: token.exp,
                hlc: token.hlc,
                superseded: 1,
              })
              .onConflict((oc) => {
                return oc.columns(['grantor', 'audience', 'resource', 'jti']).doNothing()
              })
              .execute()
            return false
          }

          if (existing != null && existing.jti !== token.jti) {
            await trx
              .updateTable('delegation_tokens')
              .set({
                superseded: 1,
                updated_at: adapter.encodeTimestamp(
                  new Date(token.atTime == null ? now() : token.atTime * 1000),
                ) as number,
              })
              .where('grantor', '=', grantor)
              .where('audience', '=', audience)
              .where('resource', '=', token.resource)
              .where('superseded', '=', 0)
              .execute()
          }

          await trx
            .insertInto('delegation_tokens')
            .values({
              ...key,
              jti: token.jti,
              token: token.token,
              act: token.act,
              exp: token.exp,
              hlc: token.hlc,
              superseded: 0,
            })
            .onConflict((oc) => {
              return oc.columns(['grantor', 'audience', 'resource', 'jti']).doUpdateSet((eb) => {
                return {
                  token: eb.ref('excluded.token'),
                  act: eb.ref('excluded.act'),
                  exp: eb.ref('excluded.exp'),
                  hlc: eb.ref('excluded.hlc'),
                  superseded: 0,
                  updated_at: adapter.encodeTimestamp(
                    new Date(token.atTime == null ? now() : token.atTime * 1000),
                  ) as number,
                }
              })
            })
            .execute()

          return (
            existing == null ||
            existing.jti !== token.jti ||
            existing.token !== token.token ||
            existing.act !== token.act ||
            existing.exp !== token.exp
          )
        },
      })
    },

    async getDelegationTokens(params: {
      grantor: string
      audience: string
    }): Promise<Array<DelegationToken>> {
      return await db
        .selectFrom('delegation_tokens')
        .selectAll()
        .where('grantor', '=', normalizeDID(params.grantor))
        .where('audience', '=', normalizeDID(params.audience))
        .where('delegation_tokens.superseded', '=', 0)
        .execute()
    },

    async getHeldTokens(params) {
      return await heldTokens(params).selectAll('delegation_tokens').execute()
    },

    async getHeldTokenStats(params) {
      const length = tokenBytes()
      const row = await heldTokens(params)
        .select((eb) => [
          eb.fn.countAll().as('count'),
          sql<number | string>`coalesce(sum(${length}), 0)`.as('bytes'),
        ])
        .executeTakeFirstOrThrow()
      const count = Number(row.count)
      const bytes = Number(row.bytes)
      if (!Number.isSafeInteger(count) || !Number.isSafeInteger(bytes)) {
        throw new RangeError('Held-token statistics exceed the safe integer range')
      }
      return { count, bytes }
    },

    async getHeldTokenPage(params) {
      if (
        !Number.isInteger(params.limit) ||
        params.limit < 1 ||
        params.limit > MAX_HELD_TOKEN_PAGE_SIZE
      ) {
        throw new RangeError(`limit must be an integer from 1 to ${MAX_HELD_TOKEN_PAGE_SIZE}`)
      }
      const { maxBytes } = params
      if (maxBytes !== undefined && (!Number.isSafeInteger(maxBytes) || maxBytes <= 0)) {
        throw new RangeError('maxBytes must be a positive safe integer')
      }
      if (maxBytes !== undefined) {
        const candidates = heldTokensAfter(params, params.after)
          .select([
            'delegation_tokens.grantor',
            'delegation_tokens.audience',
            'delegation_tokens.resource',
            'delegation_tokens.jti',
            tokenBytes().as('bytes'),
          ])
          .orderBy('delegation_tokens.grantor')
          .orderBy('delegation_tokens.resource')
          .orderBy('delegation_tokens.jti')
          .limit(params.limit)
        const rows = await db
          .with('held_candidates', () => candidates)
          .with('held_running', (qb) =>
            qb
              .selectFrom('held_candidates')
              .selectAll()
              .select([
                sql<
                  number | string
                >`sum(bytes) over (order by grantor, resource, jti rows unbounded preceding)`.as(
                  'total',
                ),
                sql<number>`row_number() over (order by grantor, resource, jti)`.as('position'),
              ]),
          )
          .selectFrom('held_running')
          .leftJoin('delegation_tokens', (join) =>
            join
              .onRef('delegation_tokens.grantor', '=', 'held_running.grantor')
              .onRef('delegation_tokens.audience', '=', 'held_running.audience')
              .onRef('delegation_tokens.resource', '=', 'held_running.resource')
              .onRef('delegation_tokens.jti', '=', 'held_running.jti')
              .on('held_running.total', '<=', maxBytes),
          )
          .selectAll('delegation_tokens')
          .select(['held_running.jti as candidate_jti', 'held_running.bytes'])
          .where((eb) =>
            eb.or([
              eb('held_running.total', '<=', maxBytes),
              eb('held_running.position', '=', sql.lit(1)),
            ]),
          )
          .orderBy('held_running.grantor')
          .orderBy('held_running.resource')
          .orderBy('held_running.jti')
          .execute()
        const first = rows[0]
        if (first == null) return { tokens: [], next: null }
        if (first.jti == null) {
          return {
            tokens: [],
            next: params.after ?? null,
            oversized: { jti: first.candidate_jti, bytes: Number(first.bytes) },
          }
        }
        const tokens = rows.map(
          ({ candidate_jti: _key, bytes: _bytes, ...token }) => token as DelegationToken,
        )
        const last = rows.at(-1) ?? first
        const cursor = JSON.stringify([last.grantor, last.resource, last.jti])
        const more = await heldTokensAfter(params, cursor)
          .select('delegation_tokens.jti')
          .limit(1)
          .executeTakeFirst()
        return { tokens, next: more == null ? null : cursor }
      }
      const tokens = await heldTokensAfter(params, params.after)
        .selectAll('delegation_tokens')
        .orderBy('delegation_tokens.grantor')
        .orderBy('delegation_tokens.resource')
        .orderBy('delegation_tokens.jti')
        .limit(params.limit)
        .execute()
      const last = tokens.at(-1)
      if (last == null || tokens.length < params.limit) return { tokens, next: null }
      const cursor = JSON.stringify([last.grantor, last.resource, last.jti])
      const more = await heldTokensAfter(params, cursor)
        .select('delegation_tokens.jti')
        .limit(1)
        .executeTakeFirst()
      return { tokens, next: more == null ? null : cursor }
    },

    async listIssuedTokens(grantor: string): Promise<Array<DelegationToken>> {
      return await db
        .selectFrom('delegation_tokens')
        .selectAll()
        .where('grantor', '=', normalizeDID(grantor))
        .where('superseded', '=', 0)
        .execute()
    },

    async listUnrevokedSupersededTokens(params): Promise<Array<DelegationToken>> {
      const grantor = normalizeDID(params.grantor)
      return await db
        .selectFrom('delegation_tokens')
        .leftJoin('revoked_capabilities', (join) => {
          return join
            .onRef('revoked_capabilities.jti', '=', 'delegation_tokens.jti')
            .onRef('revoked_capabilities.revoker_did', '=', 'delegation_tokens.grantor')
        })
        .selectAll('delegation_tokens')
        .where('delegation_tokens.grantor', '=', grantor)
        .where('audience', '=', normalizeDID(params.audience))
        .where('resource', '=', params.resource)
        .where('delegation_tokens.superseded', '=', 1)
        .where('exp', '>=', params.atTime)
        .where('revoked_capabilities.jti', 'is', null)
        .orderBy('delegation_tokens.hlc')
        .orderBy('delegation_tokens.jti')
        .execute()
    },

    async getDelegationTokenByGrantorJTI(params: {
      jti: string
      grantor: string
    }): Promise<DelegationToken | null> {
      const grantor = normalizeDID(params.grantor)
      const rows = await db
        .selectFrom('delegation_tokens')
        .selectAll()
        .where('jti', '=', params.jti)
        .where('grantor', '=', grantor)
        .limit(2)
        .execute()
      if (rows.length > 1) {
        throw new Error(
          `Ambiguous delegation token: grantor ${grantor} holds more than one row for jti ${params.jti}`,
        )
      }
      return rows[0] ?? null
    },

    async listDelegationTokensByJTI(jti: string): Promise<Array<DelegationToken>> {
      return await db
        .selectFrom('delegation_tokens')
        .selectAll()
        .where('jti', '=', jti)
        .orderBy('grantor')
        .execute()
    },

    async removeDelegationToken(params: { jti: string }): Promise<boolean> {
      const result = await db
        .deleteFrom('delegation_tokens')
        .where('jti', '=', params.jti)
        .executeTakeFirst()
      return (result.numDeletedRows ?? 0n) > 0n
    },

    async addRevocation(input: DelegationStoreAPIAddRevocationParams): Promise<boolean> {
      const revokerDID = normalizeDID(input.revoker_did)
      const revokedIat = Math.min(
        input.revoked_iat,
        Math.floor(input.atTime ?? nowSeconds()) + MAX_REVOCATION_FUTURE_DRIFT_SECONDS,
      )
      const verifiedAt = input.verified_at ?? null
      const capExp = input.cap_exp ?? null
      return await withStoreTransaction(db, async (trx) => {
        const existing = await trx
          .selectFrom('revoked_capabilities')
          .select(['revoked_iat', 'revocation_token', 'verified_at', 'cap_exp', 'hlc'])
          .where('jti', '=', input.jti)
          .where('revoker_did', '=', revokerDID)
          .executeTakeFirst()

        await trx
          .insertInto('revoked_capabilities')
          .values({
            jti: input.jti,
            revoker_did: revokerDID,
            revoked_iat: revokedIat,
            revocation_token: input.revocation_token,
            verified_at: verifiedAt,
            cap_exp: capExp,
            hlc: input.hlc,
          })
          .onConflict((oc) => {
            return oc
              .columns(['jti', 'revoker_did'])
              .doUpdateSet((eb) => {
                return {
                  revoked_iat: eb.ref('excluded.revoked_iat'),
                  revocation_token: eb.ref('excluded.revocation_token'),
                  verified_at: eb.ref('excluded.verified_at'),
                  cap_exp: eb.ref('excluded.cap_exp'),
                  hlc: eb.ref('excluded.hlc'),
                  updated_at: adapter.encodeTimestamp(
                    new Date(input.atTime == null ? now() : input.atTime * 1000),
                  ) as number,
                }
              })
              .where((eb) => eb('excluded.hlc', '>', eb.ref('revoked_capabilities.hlc')))
          })
          .execute()

        if (existing == null) {
          return true
        }
        if (input.hlc <= existing.hlc) {
          return false
        }
        return (
          existing.revoked_iat !== revokedIat ||
          existing.revocation_token !== input.revocation_token ||
          existing.verified_at !== verifiedAt ||
          existing.cap_exp !== capExp
        )
      })
    },

    async getRevocationByIssuer({ jti, issuer }): Promise<RevokedCapability | null> {
      const row = await db
        .selectFrom('revoked_capabilities')
        .selectAll()
        .where('jti', '=', jti)
        .where('revoker_did', '=', normalizeDID(issuer))
        .executeTakeFirst()
      return row ?? null
    },

    async listRevocations(jti: string): Promise<Array<RevokedCapability>> {
      return await db
        .selectFrom('revoked_capabilities')
        .selectAll()
        .where('jti', '=', jti)
        .orderBy('revoker_did')
        .execute()
    },

    async isRevokedBy({ jti, issuer }): Promise<boolean> {
      const row = await db
        .selectFrom('revoked_capabilities')
        .select('jti')
        .where('jti', '=', jti)
        .where('revoker_did', '=', normalizeDID(issuer))
        .where('verified_at', 'is not', null)
        .executeTakeFirst()
      return row != null
    },

    async getHeldRevocations(params: { audience: string }): Promise<Array<HeldRevocation>> {
      const rows = await db
        .selectFrom('revoked_capabilities')
        .innerJoin('delegation_tokens', (join) => {
          return join
            .onRef('delegation_tokens.jti', '=', 'revoked_capabilities.jti')
            .onRef('delegation_tokens.grantor', '=', 'revoked_capabilities.revoker_did')
        })
        .select([
          'revoked_capabilities.jti as jti',
          'delegation_tokens.grantor as grantor',
          'delegation_tokens.audience as audience',
          'revoked_capabilities.revoker_did as revoker_did',
          'revoked_capabilities.revoked_iat as revoked_iat',
          'revoked_capabilities.verified_at as verified_at',
          'revoked_capabilities.cap_exp as cap_exp',
        ])
        .where('revoked_capabilities.verified_at', 'is not', null)
        .where('delegation_tokens.audience', '=', normalizeDID(params.audience))
        .execute()
      return rows.map((row) => {
        return {
          jti: row.jti,
          grantor: row.grantor,
          audience: row.audience,
          revoker_did: row.revoker_did,
          revoked_iat: row.revoked_iat,
          verified_at: row.verified_at as number,
          cap_exp: row.cap_exp,
        }
      })
    },

    async markRevocationVerified({ jti, issuer, cap_exp, verified_at, atTime }): Promise<boolean> {
      const result = await db
        .updateTable('revoked_capabilities')
        .set({
          verified_at: Math.floor(verified_at ?? atTime ?? nowSeconds()),
          cap_exp,
          updated_at: adapter.encodeTimestamp(
            new Date(atTime == null ? now() : atTime * 1000),
          ) as number,
        })
        .where('jti', '=', jti)
        .where('revoker_did', '=', normalizeDID(issuer))
        .where('verified_at', 'is', null)
        .executeTakeFirst()
      return (result.numUpdatedRows ?? 0n) > 0n
    },

    async getPendingRevocationByIssuer({ jti, issuer }): Promise<RevokedCapability | null> {
      const row = await db
        .selectFrom('revoked_capabilities')
        .selectAll()
        .where('jti', '=', jti)
        .where('revoker_did', '=', normalizeDID(issuer))
        .where('verified_at', 'is', null)
        .executeTakeFirst()
      return row ?? null
    },

    async deletePendingRevocationsFromOtherIssuers({ jti, issuer }): Promise<number> {
      const result = await db
        .deleteFrom('revoked_capabilities')
        .where('jti', '=', jti)
        .where('revoker_did', '!=', normalizeDID(issuer))
        .where('verified_at', 'is', null)
        .executeTakeFirst()
      return Number(result.numDeletedRows ?? 0n)
    },

    async purgeExpiredRevocations(params?: PurgeParams): Promise<number> {
      const cutoff = Math.floor(params?.atTime ?? nowSeconds()) - resolveGraceSeconds(params)
      const result = await db
        .deleteFrom('revoked_capabilities')
        .where('verified_at', 'is not', null)
        .where('cap_exp', 'is not', null)
        .where('cap_exp', '<', cutoff)
        .executeTakeFirst()
      return Number(result.numDeletedRows ?? 0n)
    },

    async purgeDeadPendingRevocations(params?: PurgeParams): Promise<number> {
      const cutoff =
        Math.floor(params?.atTime ?? nowSeconds()) -
        MAX_CAP_TTL_SECONDS -
        resolveGraceSeconds(params)
      const result = await db
        .deleteFrom('revoked_capabilities')
        .where('verified_at', 'is', null)
        .where('revoked_iat', '<', cutoff)
        .executeTakeFirst()
      return Number(result.numDeletedRows ?? 0n)
    },
  }

  storeDatabases.set(api, db)
  return api
}

export type DelegationStoreAPIGetRevocationByIssuerParams = { jti: string; issuer: string }

export type DelegationStoreAPIIsRevokedByParams = { jti: string; issuer: string }

export type DelegationStoreAPIMarkRevocationVerifiedParams = {
  jti: string
  issuer: string
  cap_exp: number
  verified_at?: number
  atTime?: number
}

export type DelegationStoreAPIGetPendingRevocationByIssuerParams = { jti: string; issuer: string }

export type DelegationStoreAPIDeletePendingRevocationsFromOtherIssuersParams = {
  jti: string
  issuer: string
}

export type DelegationStoreAPIAddDelegationTokenParams = InsertDelegationToken & { atTime?: number }

export type DelegationStoreAPIAddRevocationParams = InsertRevokedCapability & { atTime?: number }
