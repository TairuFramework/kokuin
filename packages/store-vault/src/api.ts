import type { Adapter } from '@hozon/adapter'
import {
  type Kysely,
  type Selectable,
  type StoreContext,
  type StoreProvider,
  sql,
  withKeyLock,
  withKeyLocks,
  withStoreTransaction,
} from '@hozon/db'

import type { WrappingValues } from './batch.js'
import {
  deleteEntryRows,
  deleteWrappingRows,
  ENTRY_COLUMNS,
  selectEntries,
  selectWrappings,
  statementChunks,
  upsertEntries,
  upsertWrappings,
  WRAPPING_COLUMNS,
} from './batch.js'
import { isAttributes, isDescriptors, readColumn } from './read-json.js'
import { claimModes, VaultModeConflict, vaultDatabases } from './record-context.js'
import { getVaultRecordsStore } from './record-definition.js'
import type { VaultRecordsTables } from './record-tables.js'
import { VaultRecordRowError, type VaultRecordRowErrorParams } from './records-rows.js'
import { settleAll } from './settle.js'
import { snapshotData } from './snapshot.js'
import type {
  VaultEntryTable,
  VaultKeyTable,
  VaultStoreTables,
  VaultWrappingTable,
} from './tables.js'
import type {
  EntryAddress,
  EntryRow,
  KeyAddress,
  KeyRow,
  UpdateEntryResult,
  VaultStoreAPI,
  WrappingRow,
} from './types.js'

export type LocalModeParams = {
  trx: Kysely<VaultStoreTables>
  type: 'vault.key' | 'vault.entry' | 'vault.wrapping'
  owner: string
  id: string
}

const databases = new WeakMap<VaultStoreAPI, Kysely<VaultStoreTables>>()

async function transactionDatabase(provider: StoreProvider): Promise<Kysely<VaultStoreTables>> {
  const store = (await provider.getStore('vault')) as VaultStoreAPI
  const db = databases.get(store)

  if (db == null) throw new Error('Vault store database is unavailable')

  return db
}

function lockTuple(address: KeyAddress): Array<string> {
  return [JSON.stringify([address.ownerDID, address.keyID])]
}

function readRow<Row>(key: Omit<VaultRecordRowErrorParams, 'cause'>, read: () => Row): Row {
  try {
    return read()
  } catch (cause) {
    // biome-ignore lint/style/useErrorCause: the constructor forwards cause
    throw new VaultRecordRowError({ ...key, cause })
  }
}

function keyRow(row: Selectable<VaultKeyTable>): KeyRow {
  return {
    ownerDID: row.owner_did,
    keyID: row.key_id,
    suite: row.suite,
    version: row.version,
    state: row.state,
  }
}

function entryRow(row: Selectable<VaultEntryTable>): EntryRow {
  const key = { type: 'vault.entry', owner: row.owner_did, id: row.entry_id }
  return {
    ownerDID: row.owner_did,
    entryID: row.entry_id,
    keyID: row.key_id,
    keyVersion: row.key_version,
    kind: row.kind,
    label: row.label,
    attributes: readRow(key, () => readColumn(row.attributes, isAttributes)),
    iv: Uint8Array.from(row.iv),
    ciphertext: Uint8Array.from(row.ciphertext),
    hlc: row.hlc,
    provenance: row.provenance,
  }
}

function wrappingRow(row: Selectable<VaultWrappingTable>): WrappingRow {
  const key = { type: 'vault.wrapping', owner: row.owner_did, id: row.wrapping_id }
  return {
    ownerDID: row.owner_did,
    wrappingID: row.wrapping_id,
    keyID: row.key_id,
    keyVersion: row.key_version,
    descriptors: readRow(key, () => readColumn(row.descriptors, isDescriptors)),
    descriptorDigest: row.descriptor_digest,
    iv: Uint8Array.from(row.iv),
    wrappedKey: Uint8Array.from(row.wrapped_key),
    recipientDID: row.recipient_did,
    provenance: row.provenance,
  }
}

export async function getEntryKey(
  store: VaultStoreAPI,
  address: EntryAddress,
): Promise<KeyAddress | undefined> {
  const db = databases.get(store)
  if (db == null) return await store.getEntry(address)

  return await withStoreTransaction(db, async (trx) => {
    return await trx
      .selectFrom('vault_entries')
      .select(['owner_did as ownerDID', 'key_id as keyID'])
      .where('owner_did', '=', address.ownerDID)
      .where('entry_id', '=', address.entryID)
      .executeTakeFirst()
  })
}

export type CreateVaultStoreParams = {
  db: Kysely<VaultStoreTables>
  adapter: Adapter
  context: StoreContext
}

export function createVaultStore({ context, adapter, db }: CreateVaultStoreParams): VaultStoreAPI {
  const read = <Result>(
    fn: (trx: Kysely<VaultStoreTables>) => Promise<Result>,
  ): Promise<Result> => {
    return withStoreTransaction(db, fn)
  }
  const locked = async <Result>(
    addresses: ReadonlyArray<KeyAddress>,
    fn: (trx: Kysely<VaultStoreTables>) => Promise<Result>,
  ): Promise<Result> => {
    const run = async (provider: StoreProvider): Promise<Result> => {
      return withStoreTransaction(await transactionDatabase(provider), fn)
    }
    const address = addresses[0]

    if (addresses.length === 1 && address != null) {
      return withKeyLock({
        provider: context.provider,
        table: 'vault_keys',
        key: lockTuple(address),
        fn: run,
      })
    }

    return withKeyLocks({
      provider: context.provider,
      table: 'vault_keys',
      keys: addresses.map(lockTuple),
      fn: run,
    })
  }
  const localModes = async (
    trx: Kysely<VaultStoreTables>,
    type: 'vault.key' | 'vault.entry' | 'vault.wrapping',
    keys: ReadonlyArray<{ owner: string; id: string }>,
  ): Promise<void> => {
    if (keys.length === 0) return

    const table =
      type === 'vault.key'
        ? 'vault_keys'
        : type === 'vault.entry'
          ? 'vault_entries'
          : 'vault_wrappings'
    const column =
      type === 'vault.key' ? 'key_id' : type === 'vault.entry' ? 'entry_id' : 'wrapping_id'
    const rows = await settleAll(
      statementChunks(keys, 2).map((part) => {
        return trx
          .selectFrom(table)
          .select('mode')
          .where((eb) => {
            return eb.or(
              part.map((key) => eb.and([eb('owner_did', '=', key.owner), eb(column, '=', key.id)])),
            )
          })
          .execute()
      }),
    )

    if (rows.flat().some((row) => row.mode === 'replicated')) throw new VaultModeConflict()

    if (context.provider.hasStore('vault-records')) {
      await getVaultRecordsStore({ provider: context.provider })
      await claimModes(
        trx as Kysely<VaultRecordsTables>,
        keys.map((key) => ({ type, owner: key.owner, id: key.id })),
        'local',
      )
    }
  }
  const localMode = ({ trx, type, owner, id }: LocalModeParams): Promise<void> => {
    return localModes(trx, type, [{ owner, id }])
  }
  const keysOf = (rows: ReadonlyArray<KeyAddress>): Array<KeyAddress> => {
    return [
      ...new Map(
        rows.map((row) => {
          return [
            JSON.stringify([row.ownerDID, row.keyID]),
            { ownerDID: row.ownerDID, keyID: row.keyID },
          ]
        }),
      ).values(),
    ]
  }
  const lastWrites = <Row extends KeyAddress>(
    rows: ReadonlyArray<Row>,
    address: (row: Row) => string,
  ): { rows: Array<Row>; rekeyed: boolean } => {
    const unique = new Map<string, Row>()
    let rekeyed = false

    for (const row of rows) {
      const id = address(row)
      const previous = unique.get(id)

      if (previous !== undefined && previous.keyID !== row.keyID) rekeyed = true

      unique.delete(id)
      unique.set(id, row)
    }

    return { rows: [...unique.values()], rekeyed }
  }
  const wrappingValues = (row: WrappingRow): WrappingValues => {
    return {
      owner_did: row.ownerDID,
      wrapping_id: row.wrappingID,
      key_id: row.keyID,
      key_version: row.keyVersion,
      descriptors: adapter.encodeJSON(row.descriptors) as WrappingRow['descriptors'],
      descriptor_digest: row.descriptorDigest,
      iv: adapter.encodeBinary(row.iv) as Uint8Array,
      wrapped_key: adapter.encodeBinary(row.wrappedKey) as Uint8Array,
      recipient_did: row.recipientDID,
      provenance: row.provenance,
    }
  }
  const written = (results: Array<{ numInsertedOrUpdatedRows?: bigint }>): bigint => {
    return results.reduce((sum, result) => sum + (result.numInsertedOrUpdatedRows ?? 0n), 0n)
  }
  const selectEntry = (trx: Kysely<VaultStoreTables>, address: EntryAddress) => {
    return trx
      .selectFrom('vault_entries')
      .selectAll()
      .where('owner_did', '=', address.ownerDID)
      .where('entry_id', '=', address.entryID)
  }
  const entryValues = (row: EntryRow) => {
    return {
      owner_did: row.ownerDID,
      entry_id: row.entryID,
      key_id: row.keyID,
      key_version: row.keyVersion,
      kind: row.kind,
      label: row.label,
      attributes: adapter.encodeJSON(row.attributes) as Record<string, string>,
      iv: adapter.encodeBinary(row.iv) as Uint8Array,
      ciphertext: adapter.encodeBinary(row.ciphertext) as Uint8Array,
      hlc: row.hlc,
      provenance: row.provenance,
    }
  }
  const updateEntry = async (row: EntryRow, expectedHLC?: string): Promise<UpdateEntryResult> => {
    return locked([row], async (trx) => {
      await localMode({ trx, type: 'vault.entry', owner: row.ownerDID, id: row.entryID })

      let update = trx
        .updateTable('vault_entries')
        .set(entryValues(row))
        .where('owner_did', '=', row.ownerDID)
        .where('entry_id', '=', row.entryID)
        .where('key_id', '=', row.keyID)

      if (expectedHLC !== undefined) update = update.where('hlc', '=', expectedHLC)

      const result = await update.executeTakeFirst()

      if (result.numUpdatedRows > 0n) return 'updated'

      if (expectedHLC !== undefined) {
        const existing = await selectEntry(trx, row)
          .where('key_id', '=', row.keyID)
          .executeTakeFirst()

        if (existing != null && existing.hlc !== expectedHLC) return 'superseded'
      }

      return 'absent'
    })
  }
  const api: VaultStoreAPI = {
    isTransaction: db.isTransaction,
    async transaction(fn) {
      return context.provider.withTransaction(async (tx) => {
        const store = (await tx.getStore('vault')) as VaultStoreAPI

        return withStoreTransaction(await transactionDatabase(tx), async () => fn(store))
      })
    },
    async lockKeyRow(input) {
      const address = snapshotData(input)
      if (!context.provider.isTransactionBound) throw new Error('Key locks require a transaction')

      await locked([address], async () => {})
    },
    async lockKeyRows(input) {
      const addresses = snapshotData(input)
      if (!context.provider.isTransactionBound) throw new Error('Key locks require a transaction')

      await locked(addresses, async () => {})
    },
    async putKey(input) {
      const row = snapshotData(input)
      await locked([row], async (trx) => {
        await localMode({ trx, type: 'vault.key', owner: row.ownerDID, id: row.keyID })

        const values = {
          owner_did: row.ownerDID,
          key_id: row.keyID,
          suite: row.suite,
          version: row.version,
          state: row.state,
        }

        await trx
          .insertInto('vault_keys')
          .values(values)
          .onConflict((oc) => {
            return oc
              .columns(['owner_did', 'key_id'])
              .doUpdateSet({ suite: row.suite, version: row.version, state: row.state })
              .where('vault_keys.version', '<=', row.version)
          })
          .execute()
      })
    },
    async getKey(address) {
      return read(async (trx) => {
        const row = await trx
          .selectFrom('vault_keys')
          .selectAll()
          .where('owner_did', '=', address.ownerDID)
          .where('key_id', '=', address.keyID)
          .executeTakeFirst()

        return row == null ? undefined : keyRow(row)
      })
    },
    async listKeys(ownerDID) {
      return read(async (trx) => {
        const rows = await trx
          .selectFrom('vault_keys')
          .selectAll()
          .where('owner_did', '=', ownerDID)
          .orderBy('key_id')
          .execute()

        return rows.map(keyRow)
      })
    },
    async listKeyOwners(keyID) {
      return read(async (trx) => {
        const rows = await trx
          .selectFrom('vault_keys')
          .select('owner_did')
          .where('key_id', '=', keyID)
          .orderBy('owner_did')
          .execute()

        return rows.map((row) => row.owner_did)
      })
    },
    async setKeyState(input) {
      const row = snapshotData(input)
      await locked([row], async (trx) => {
        await localMode({ trx, type: 'vault.key', owner: row.ownerDID, id: row.keyID })
        await trx
          .updateTable('vault_keys')
          .set({ state: row.state })
          .where('owner_did', '=', row.ownerDID)
          .where('key_id', '=', row.keyID)
          .execute()
      })
    },
    async setKeyVersion(input) {
      const row = snapshotData(input)
      await locked([row], async (trx) => {
        await localMode({ trx, type: 'vault.key', owner: row.ownerDID, id: row.keyID })
        await trx
          .updateTable('vault_keys')
          .set({ version: row.version })
          .where('owner_did', '=', row.ownerDID)
          .where('key_id', '=', row.keyID)
          .where('version', '<=', row.version)
          .execute()
      })
    },
    async deleteKey(input) {
      const address = snapshotData(input)
      await locked([address], async (trx) => {
        await localMode({ trx, type: 'vault.key', owner: address.ownerDID, id: address.keyID })
        await trx
          .deleteFrom('vault_keys')
          .where('owner_did', '=', address.ownerDID)
          .where('key_id', '=', address.keyID)
          .execute()
      })
    },
    async putWrapping(row) {
      await api.putWrappings([row])
    },
    async putWrappings(source) {
      const input = snapshotData(source)
      const { rows, rekeyed } = lastWrites(input, (row) => {
        return JSON.stringify([row.ownerDID, row.wrappingID])
      })

      if (rows.length === 0) return

      await locked(keysOf(input), async (trx) => {
        await localModes(
          trx,
          'vault.wrapping',
          rows.map((row) => ({ owner: row.ownerDID, id: row.wrappingID })),
        )

        if (rekeyed) throw new Error('Wrapping belongs to another key')

        const keyOf = new Map(
          rows.map((row) => [JSON.stringify([row.ownerDID, row.wrappingID]), row.keyID]),
        )
        const existing = await settleAll(
          statementChunks(rows, 2).map((part) => {
            return selectWrappings(
              trx,
              part.map((row) => ({ owner_did: row.ownerDID, wrapping_id: row.wrappingID })),
            ).execute()
          }),
        )

        if (
          existing.flat().some((held) => {
            return keyOf.get(JSON.stringify([held.owner_did, held.wrapping_id])) !== held.key_id
          })
        )
          throw new Error('Wrapping belongs to another key')

        const results = await settleAll(
          statementChunks(rows, WRAPPING_COLUMNS).map((part) => {
            return upsertWrappings(trx, part.map(wrappingValues)).executeTakeFirstOrThrow()
          }),
        )

        if (written(results) !== BigInt(rows.length))
          throw new Error('Wrapping belongs to another key')
      })
    },
    async getWrapping(address) {
      return read(async (trx) => {
        const row = await trx
          .selectFrom('vault_wrappings')
          .selectAll()
          .where('owner_did', '=', address.ownerDID)
          .where('wrapping_id', '=', address.wrappingID)
          .executeTakeFirst()

        return row == null ? undefined : wrappingRow(row)
      })
    },
    async listWrappings(address) {
      return read(async (trx) => {
        let query = trx
          .selectFrom('vault_wrappings')
          .selectAll()
          .where('owner_did', '=', address.ownerDID)
          .where('key_id', '=', address.keyID)

        if (address.keyVersion !== undefined)
          query = query.where('key_version', '=', address.keyVersion)

        return (await query.orderBy('wrapping_id').execute()).map(wrappingRow)
      })
    },
    async deleteWrapping(address) {
      await api.deleteWrappings([address])
    },
    async deleteWrappings(source) {
      const addresses = snapshotData(source)
      if (addresses.length === 0) return

      const rows = (
        await read((trx) => {
          return settleAll(
            statementChunks(addresses, 2).map((part) => {
              return selectWrappings(
                trx,
                part.map((address) => {
                  return { owner_did: address.ownerDID, wrapping_id: address.wrappingID }
                }),
              ).execute()
            }),
          )
        })
      ).flat()

      if (rows.length === 0) return

      await locked(
        keysOf(rows.map((row) => ({ ownerDID: row.owner_did, keyID: row.key_id }))),
        async (trx) => {
          await localModes(
            trx,
            'vault.wrapping',
            rows.map((row) => ({ owner: row.owner_did, id: row.wrapping_id })),
          )
          await settleAll(
            statementChunks(rows, 3).map((part) => deleteWrappingRows(trx, part).execute()),
          )
        },
      )
    },
    async deleteWrappingsBelowVersion(source) {
      const address = snapshotData(source)
      await locked([address], async (trx) => {
        const rows = await trx
          .selectFrom('vault_wrappings')
          .selectAll()
          .where('owner_did', '=', address.ownerDID)
          .where('key_id', '=', address.keyID)
          .where('key_version', '<', address.keyVersion)
          .execute()

        await localModes(
          trx,
          'vault.wrapping',
          rows.map((row) => ({ owner: row.owner_did, id: row.wrapping_id })),
        )

        await trx
          .deleteFrom('vault_wrappings')
          .where('owner_did', '=', address.ownerDID)
          .where('key_id', '=', address.keyID)
          .where('key_version', '<', address.keyVersion)
          .execute()
      })
    },
    async putEntry(row) {
      await api.putEntries([row])
    },
    async putEntries(source) {
      const input = snapshotData(source)
      const { rows, rekeyed } = lastWrites(input, (row) => {
        return JSON.stringify([row.ownerDID, row.entryID])
      })

      if (rows.length === 0) return

      await locked(keysOf(input), async (trx) => {
        await localModes(
          trx,
          'vault.entry',
          rows.map((row) => ({ owner: row.ownerDID, id: row.entryID })),
        )

        if (rekeyed) throw new Error('Entry belongs to another key')

        const keyOf = new Map(
          rows.map((row) => [JSON.stringify([row.ownerDID, row.entryID]), row.keyID]),
        )
        const existing = await settleAll(
          statementChunks(rows, 2).map((part) => {
            return selectEntries(
              trx,
              part.map((row) => ({ owner_did: row.ownerDID, entry_id: row.entryID })),
            ).execute()
          }),
        )

        if (
          existing
            .flat()
            .some(
              (held) => keyOf.get(JSON.stringify([held.owner_did, held.entry_id])) !== held.key_id,
            )
        )
          throw new Error('Entry belongs to another key')

        const results = await settleAll(
          statementChunks(rows, ENTRY_COLUMNS).map((part) => {
            return upsertEntries(trx, part.map(entryValues)).executeTakeFirstOrThrow()
          }),
        )

        if (written(results) !== BigInt(rows.length))
          throw new Error('Entry belongs to another key')
      })
    },
    async moveEntry(input) {
      const row = snapshotData(input)
      const source = await api.getEntry(row)

      if (source == null) return

      await locked([source, row], async (trx) => {
        await localMode({ trx, type: 'vault.entry', owner: row.ownerDID, id: row.entryID })
        await trx
          .updateTable('vault_entries')
          .set(entryValues(row))
          .where('owner_did', '=', row.ownerDID)
          .where('entry_id', '=', row.entryID)
          .where('key_id', '=', source.keyID)
          .execute()
      })
    },
    async updateEntryIfPresent(source) {
      const row = snapshotData(source)
      return (await updateEntry(row)) as 'updated' | 'absent'
    },
    async updateEntryIfUnchanged(source) {
      const row = snapshotData(source)
      return updateEntry(row, row.expectedHLC)
    },
    async getEntry(address) {
      return read(async (trx) => {
        const row = await selectEntry(trx, address).executeTakeFirst()

        return row == null ? undefined : entryRow(row)
      })
    },
    async getEntryWithProvenance(address) {
      return api.getEntry(address)
    },
    async listEntryOwners(entryID) {
      return read(async (trx) => {
        const rows = await trx
          .selectFrom('vault_entries')
          .select('owner_did')
          .where('entry_id', '=', entryID)
          .orderBy('owner_did')
          .execute()

        return rows.map((row) => row.owner_did)
      })
    },
    async listEntries(filter) {
      return read(async (trx) => {
        let query = trx
          .selectFrom('vault_entries')
          .selectAll()
          .where('owner_did', '=', filter.ownerDID)
          .where('key_id', '=', filter.keyID)

        if (filter.kind !== undefined) query = query.where('kind', '=', filter.kind)

        if (filter.label !== undefined) query = query.where('label', '=', filter.label)

        if (filter.attributes !== undefined) {
          const attributes = JSON.stringify(filter.attributes)
          const column = sql.ref('vault_entries.attributes')

          query = query.where(
            adapter.kind === 'postgres'
              ? sql<boolean>`${column} @> ${attributes}::text::jsonb`
              : sql<boolean>`not exists (
                select 1 from json_each(${attributes}) as wanted
                where not exists (
                  select 1 from json_each(${column}) as held
                  where held.key = wanted.key and held.type = 'text' and held.value = wanted.value
                )
              )`,
          )
        }

        return (await query.orderBy('entry_id').execute()).map(entryRow)
      })
    },
    async deleteEntry(address) {
      await api.deleteEntries([address])
    },
    async deleteEntries(source) {
      const addresses = snapshotData(source)
      if (addresses.length === 0) return

      const rows = (
        await read((trx) => {
          return settleAll(
            statementChunks(addresses, 2).map((part) => {
              return selectEntries(
                trx,
                part.map((address) => ({ owner_did: address.ownerDID, entry_id: address.entryID })),
              ).execute()
            }),
          )
        })
      ).flat()

      if (rows.length === 0) return

      await locked(
        keysOf(rows.map((row) => ({ ownerDID: row.owner_did, keyID: row.key_id }))),
        async (trx) => {
          await localModes(
            trx,
            'vault.entry',
            rows.map((row) => ({ owner: row.owner_did, id: row.entry_id })),
          )
          await settleAll(
            statementChunks(rows, 3).map((part) => deleteEntryRows(trx, part).execute()),
          )
        },
      )
    },
    async getMaxEntryHLC() {
      return read(async (trx) => {
        const row = await trx
          .selectFrom('vault_entries')
          .select((eb) => eb.fn.max('hlc').as('max_hlc'))
          .executeTakeFirst()

        return row?.max_hlc ?? null
      })
    },
  }

  vaultDatabases.set(api, { db: db as Kysely<VaultRecordsTables>, adapter, context })
  databases.set(api, db)

  return api
}
