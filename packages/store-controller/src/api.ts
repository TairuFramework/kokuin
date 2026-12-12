import type { Adapter } from '@hozon/adapter'
import { type Kysely, type StoreContext, withKeyLock } from '@hozon/db'
import {
  type ControllerLog,
  isControllerLog,
  type LogStore,
  type LogStoreMergeParams,
  type SignedEvent,
} from '@kokuin/controller'

import type { ControllerStoreTables } from './tables.js'

export type ControllerStoreAPI = Omit<LogStore, 'get' | 'merge'> & {
  get(did: string, options?: ControllerStoreReadOptions): Promise<ControllerLog | undefined>
  merge(params: ControllerStoreMergeParams): Promise<ControllerLog>
  getForUpdate(
    did: string,
    options?: ControllerStoreReadOptions,
  ): Promise<ControllerLog | undefined>
  markObserved(params: ControllerStoreAPIMarkObservedParams): Promise<void>
  getObservedAt(did: string): Promise<Date | undefined>
}

export type ControllerStoreReadOptions = { refuseUnreadable?: boolean }

export class UnreadableControllerLogError extends Error {
  #did: string

  constructor(did: string) {
    super(`Unreadable controller log for ${did}`)
    this.name = 'UnreadableControllerLogError'
    this.#did = did
  }

  get did(): string {
    return this.#did
  }
}

function readLog(
  did: string,
  value: unknown,
  options?: ControllerStoreReadOptions,
): ControllerLog | undefined {
  const log = decodeLog(value)
  if (log == null && options?.refuseUnreadable) throw new UnreadableControllerLogError(did)
  return log
}

function now(): number {
  return Date.now()
}

const storeDatabases = new WeakMap<ControllerStoreAPI, Kysely<ControllerStoreTables>>()

function decodeLog(value: unknown): ControllerLog | undefined {
  let parsed: unknown = value
  if (typeof value === 'string') {
    try {
      parsed = JSON.parse(value)
    } catch {
      return undefined
    }
  }
  if (Array.isArray(parsed)) {
    return { chain: parsed as Array<SignedEvent>, events: [] }
  }
  return isControllerLog(parsed) ? parsed : undefined
}

export type CreateControllerStoreParams = {
  db: Kysely<ControllerStoreTables>
  adapter: Adapter
  context: StoreContext
}

export function createControllerStore({
  context,
  adapter,
  db,
}: CreateControllerStoreParams): ControllerStoreAPI {
  async function withLockedDatabase<Result>(
    did: string,
    fn: (trx: Kysely<ControllerStoreTables>) => Promise<Result>,
  ): Promise<Result> {
    return await withKeyLock(context.provider, 'controller_logs', [did], async (tx) => {
      const store = (await tx.getStore('controller')) as ControllerStoreAPI
      const trx = storeDatabases.get(store)
      if (trx == null) throw new Error('Controller store database is unavailable')
      return await fn(trx)
    })
  }

  const api: ControllerStoreAPI = {
    async get(
      did: string,
      options?: ControllerStoreReadOptions,
    ): Promise<ControllerLog | undefined> {
      const row = await db
        .selectFrom('controller_logs')
        .select('log')
        .where('did', '=', did)
        .executeTakeFirst()
      return row == null ? undefined : readLog(did, row.log, options)
    },

    async getForUpdate(
      did: string,
      options?: ControllerStoreReadOptions,
    ): Promise<ControllerLog | undefined> {
      return await withLockedDatabase(did, async (trx) => {
        let query = trx.selectFrom('controller_logs').select('log').where('did', '=', did)
        if (adapter.kind === 'postgres') query = query.forUpdate()
        const row = await query.executeTakeFirst()
        return row == null ? undefined : readLog(did, row.log, options)
      })
    },

    async markObserved({ did, at, atTime }): Promise<void> {
      const observedAt = at ?? new Date(atTime == null ? now() : atTime * 1000)
      await withLockedDatabase(did, async (trx) => {
        await trx
          .updateTable('controller_logs')
          .set({
            updated_at: adapter.encodeTimestamp(observedAt) as number,
          })
          .where('did', '=', did)
          .execute()
      })
    },

    async getObservedAt(did: string): Promise<Date | undefined> {
      const row = await db
        .selectFrom('controller_logs')
        .select(['created_at', 'updated_at'])
        .where('did', '=', did)
        .executeTakeFirst()
      if (row == null) return undefined
      return adapter.decodeTimestamp(row.updated_at ?? row.created_at)
    },

    async merge({
      did,
      update,
      atTime,
      refuseUnreadable,
    }: ControllerStoreMergeParams): Promise<ControllerLog> {
      return await withLockedDatabase(did, async (trx) => {
        const lock = adapter.kind === 'postgres'
        const values = (next: ControllerLog) => {
          return {
            did,
            log: adapter.encodeJSON(next) as ControllerLog,
            updated_at: adapter.encodeTimestamp(
              new Date(atTime == null ? now() : atTime * 1000),
            ) as number,
          }
        }
        const write = async (next: ControllerLog): Promise<void> => {
          await trx
            .insertInto('controller_logs')
            .values(values(next))
            .onConflict((oc) => {
              return oc.column('did').doUpdateSet((eb) => {
                return {
                  log: eb.ref('excluded.log'),
                  updated_at: eb.ref('excluded.updated_at'),
                }
              })
            })
            .execute()
        }

        let query = trx.selectFrom('controller_logs').select('log').where('did', '=', did)
        if (lock) query = query.forUpdate()
        const row = await query.executeTakeFirst()
        if (row != null || !lock) {
          const current = row == null ? undefined : readLog(did, row.log, { refuseUnreadable })
          const next = await update(current)
          if (next !== current) await write(next)
          return next
        }

        const first = await update(undefined)
        const inserted = await trx
          .insertInto('controller_logs')
          .values(values(first))
          .onConflict((oc) => oc.column('did').doNothing())
          .executeTakeFirst()
        if (Number(inserted.numInsertedOrUpdatedRows ?? 0) > 0) return first

        const raced = await query.executeTakeFirst()
        const current = raced == null ? undefined : readLog(did, raced.log, { refuseUnreadable })
        const next = await update(current)
        if (next !== current) await write(next)
        return next
      })
    },
  }

  storeDatabases.set(api, db)
  return api
}

export type ControllerStoreAPIMarkObservedParams = { did: string; at?: Date; atTime?: number }

export type ControllerStoreMergeParams = LogStoreMergeParams &
  ControllerStoreReadOptions & { atTime?: number }
