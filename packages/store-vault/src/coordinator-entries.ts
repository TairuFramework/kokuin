import { getSuite } from '@kokuin/vault'

import { getEntryKey } from './api.js'
import type { CoordinatorContext } from './coordinator-context.js'
import { VaultNotFound } from './coordinator-context.js'
import type { OpenFunctions } from './coordinator-open.js'
import type { RecordFunctions } from './coordinator-records.js'
import type {
  CoordinatorCall,
  EntryUpdateParams,
  EntryWriteParams,
  OpenedKey,
  RefreshEntryParams,
} from './coordinator-types.js'
import { VaultWriteConflict } from './record-context.js'
import { settleAll } from './settle.js'
import { snapshotCall } from './snapshot.js'
import type {
  EntryAddress,
  EntryRow,
  KeyAddress,
  UpdateEntryResult,
  VaultStoreAPI,
} from './types.js'

type SaveParams = {
  row: EntryRow
  store: VaultStoreAPI
  call: CoordinatorCall
  expectedHLC: string | null
  consumer: unknown
}

type DeleteEntryParams = EntryAddress & CoordinatorCall & { consumer?: unknown }

type LockedDeleteParams<Row extends KeyAddress> = {
  request: DeleteEntryParams
  find: (store: VaultStoreAPI) => Promise<Row | undefined>
  remove: (store: VaultStoreAPI, existing: Row) => Promise<void>
}

export type ReKeyEntryParams = EntryAddress &
  CoordinatorCall & { toKeyID: string; inputs?: EntryUpdateParams['inputs']; consumer?: unknown }

export type EntryFunctions = {
  refreshEntry(request: RefreshEntryParams): Promise<UpdateEntryResult>
  putEntry(request: EntryWriteParams): Promise<EntryAddress>
  deleteEntry(request: DeleteEntryParams): Promise<void>
  reKeyEntry(request: ReKeyEntryParams): Promise<void>
  updateEntry(request: EntryUpdateParams): Promise<void>
  updateEntryIfPresent(request: EntryUpdateParams): Promise<'updated' | 'absent'>
  updateEntryIfUnchanged(
    request: EntryUpdateParams & { expectedHLC: string },
  ): Promise<UpdateEntryResult>
}

const zeroKey = (opened: OpenedKey): void => {
  opened.contentKey.fill(0)
}

const zeroBytes = (bytes: Uint8Array): void => {
  bytes.fill(0)
}

export function createEntryFunctions(
  ctx: CoordinatorContext,
  open: OpenFunctions,
  records: RecordFunctions,
): EntryFunctions {
  const { params } = ctx

  async function save({ row, store, call, expectedHLC, consumer }: SaveParams): Promise<void> {
    if (params.mode === 'local') {
      await store.putEntry(row)

      return
    }

    const key = await ctx.key(row, store)
    const [branch, branches] = await settleAll([
      ctx.branch({ address: key, version: key.version, store }),
      ctx.branches(key, key.version, store),
    ])
    const record = await records.entry({ store, row, branch, contentHLC: row.hlc, consumer })

    await ctx.write({
      store,
      output: [record],
      preconditions: {
        key: {
          ...key,
          expectedVersion: key.version,
          expectedBranches: branches.map((b) => b.branchID),
        },
        entry: { ...row, expectedHLC },
      },
      call,
    })
  }

  async function putEntry(input: EntryWriteParams): Promise<EntryAddress> {
    const request = snapshotCall(input)
    await ctx.authorize({ operation: 'putEntry', verb: 'administer', address: request })

    return ctx.locked([request], async (store) => {
      const current = await store.getEntry(request)

      if (current !== undefined) throw new VaultWriteConflict()

      const [key, opened, hlc] = await settleAll(
        [ctx.key(request, store), open.open({ address: request, store }), params.nextHLC()],
        [undefined, zeroKey],
      )

      try {
        const encrypted = getSuite(opened.suite).encryptEntry({
          ...request,
          runtime: params.runtime,
          contentKey: opened.contentKey,
          keyVersion: key.version,
        })
        const row: EntryRow = {
          ...request,
          keyVersion: key.version,
          ...encrypted,
          hlc,
          provenance: opened.branchID,
        }

        await save({
          row,
          store,
          call: request,
          expectedHLC: null,
          consumer: request.consumer ?? null,
        })

        return { ownerDID: request.ownerDID, entryID: request.entryID }
      } finally {
        opened.contentKey.fill(0)
      }
    })
  }

  async function update(
    input: EntryUpdateParams & { expectedHLC?: string },
    operation: string,
  ): Promise<UpdateEntryResult> {
    const request = snapshotCall(input)
    await ctx.authorize({ operation, verb: 'administer', address: request })

    const observed = await params.store.getEntry(request)

    if (observed === undefined) return 'absent'

    return ctx.locked([observed], async (store) => {
      const existing = await store.getEntry(request)

      if (existing === undefined) return 'absent'

      if (existing.keyID !== observed.keyID) throw new VaultWriteConflict()

      if (request.expectedHLC !== undefined && existing.hlc !== request.expectedHLC)
        return 'superseded'

      await ctx.authorize({
        operation,
        verb: 'administer',
        address: { ...request, keyID: existing.keyID },
        store,
      })

      const [opened, hlc, info] = await settleAll(
        [
          open.open({ address: { ...existing, inputs: request.inputs }, store }),
          params.nextHLC(),
          records.entryInfo(existing, store),
        ],
        [zeroKey],
      )

      try {
        const row = {
          ...existing,
          keyVersion: opened.version,
          hlc,
          provenance: opened.branchID,
          ...getSuite(opened.suite).encryptEntry({
            ...existing,
            keyVersion: opened.version,
            runtime: params.runtime,
            contentKey: opened.contentKey,
            plaintext: request.plaintext,
          }),
        }

        await save({
          row,
          store,
          call: request,
          expectedHLC: existing.hlc,
          consumer: request.consumer === undefined ? info.consumer : request.consumer,
        })

        return 'updated'
      } finally {
        opened.contentKey.fill(0)
      }
    })
  }

  async function refreshEntry(input: RefreshEntryParams): Promise<UpdateEntryResult> {
    const request = snapshotCall(input)
    await ctx.authorize({ operation: 'refreshEntry', verb: 'administer', address: request })
    const observed = await params.store.getEntry(request)
    if (observed === undefined) return 'absent'

    return ctx.locked([observed], async (store) => {
      const existing = await store.getEntry(request)
      if (existing === undefined) return 'absent'
      if (existing.keyID !== observed.keyID) throw new VaultWriteConflict()
      if (existing.hlc !== request.expectedHLC) return 'superseded'
      await ctx.authorize({
        operation: 'refreshEntry',
        verb: 'administer',
        address: { ...request, keyID: existing.keyID },
        store,
      })
      const info = await records.entryInfo(existing, store)
      const key = await ctx.key(existing, store)
      const branches = await ctx.branches(key, key.version, store)
      const branch = await ctx.branch({ address: key, version: key.version, store })
      const plaintext = await open.decrypt({
        row: existing,
        address: { ...existing, inputs: request.inputs },
        store,
        specific: true,
      })
      try {
        const opened = await open.open({
          address: { ...existing, inputs: request.inputs },
          store,
        })
        try {
          const row: EntryRow = {
            ...existing,
            keyVersion: opened.version,
            provenance: opened.branchID,
            hlc: await params.nextHLC(),
            ...getSuite(opened.suite).encryptEntry({
              ...existing,
              keyVersion: opened.version,
              runtime: params.runtime,
              contentKey: opened.contentKey,
              plaintext,
            }),
          }
          const consumer = request.consumer === undefined ? info.consumer : request.consumer
          if (await open.revoked(existing, store)) throw new VaultNotFound()
          if (params.mode === 'local') {
            const current = await ctx.key(key, store)
            if (current.version !== key.version) throw new VaultWriteConflict()
            const result = await store.updateEntryIfUnchanged({ ...row, expectedHLC: existing.hlc })
            if (result !== 'updated') throw new VaultWriteConflict()
          } else {
            await ctx.write({
              store,
              output: [
                await records.entry({ store, row, branch, contentHLC: info.contentHLC, consumer }),
              ],
              preconditions: {
                key: {
                  ...key,
                  expectedVersion: key.version,
                  expectedBranches: branches.map((b) => b.branchID),
                },
                entry: { ...row, expectedHLC: existing.hlc },
              },
              call: request,
            })
          }
          if (await open.revoked(existing, store)) throw new VaultNotFound()
          return 'updated'
        } finally {
          opened.contentKey.fill(0)
        }
      } finally {
        plaintext.fill(0)
      }
    })
  }

  async function lockedDelete<Row extends KeyAddress>({
    request,
    find,
    remove,
  }: LockedDeleteParams<Row>): Promise<void> {
    await ctx.authorize({ operation: 'deleteEntry', verb: 'administer', address: request })

    const observed = await find(params.store)

    if (observed === undefined) return

    await ctx.locked([observed], async (store) => {
      const existing = await find(store)

      if (existing === undefined) return

      if (existing.keyID !== observed.keyID) throw new VaultWriteConflict()

      await ctx.authorize({
        operation: 'deleteEntry',
        verb: 'administer',
        address: { ...request, keyID: existing.keyID },
        store,
      })

      await remove(store, existing)
    })
  }

  async function deleteEntry(input: DeleteEntryParams): Promise<void> {
    const request = snapshotCall(input)

    if (params.mode === 'local') {
      return lockedDelete({
        request,
        find: (store) => getEntryKey(store, request),
        remove: (store) => store.deleteEntry(request),
      })
    }

    return lockedDelete({
      request,
      find: (store) => store.getEntry(request),
      remove: async (store, existing) => {
        const keyBranch = async () => {
          const key = await ctx.key(existing, store)

          return {
            key,
            branch: await ctx.branch({ address: existing, version: key.version, store }),
          }
        }
        const [{ key, branch }, info, hlc] = await settleAll([
          keyBranch(),
          records.entryInfo(existing, store),
          params.nextHLC(),
        ])
        const row = { ...existing, hlc, keyVersion: key.version }
        const record = await records.entry({
          store,
          row,
          branch,
          contentHLC: row.hlc,
          consumer: request.consumer === undefined ? info.consumer : request.consumer,
          deleted: true,
        })

        await ctx.write({
          store,
          output: [record],
          preconditions: {
            key: { ...key, expectedVersion: key.version },
            entry: { ...request, expectedHLC: existing.hlc },
          },
          call: request,
        })
      },
    })
  }

  async function reKeyEntry(input: ReKeyEntryParams): Promise<void> {
    const request = snapshotCall(input)
    await ctx.authorize({ operation: 'reKeyEntry', verb: 'administer', address: request })

    const observed = await params.store.getEntry(request)

    if (observed === undefined) throw new VaultNotFound()

    const target = { ownerDID: request.ownerDID, keyID: request.toKeyID }

    await settleAll([
      ctx.authorize({
        operation: 'reKeyEntry',
        verb: 'administer',
        address: { ...request, keyID: observed.keyID },
      }),
      ctx.authorize({
        operation: 'reKeyEntry',
        verb: 'administer',
        address: { ...request, keyID: target.keyID },
      }),
    ])
    await ctx.locked([observed, target], async (store) => {
      const existing = await store.getEntry(request)

      if (
        existing === undefined ||
        existing.keyID !== observed.keyID ||
        existing.hlc !== observed.hlc
      )
        throw new VaultWriteConflict()

      const decrypting = open.decrypt({
        row: existing,
        address: { ...existing, inputs: request.inputs },
        store,
      })
      const opening =
        request.inputs?.pin === undefined
          ? open.open({ address: { ...target, inputs: request.inputs }, store })
          : decrypting.then(() => {
              return open.open({ address: { ...target, inputs: request.inputs }, store })
            })
      const [plaintext, opened, info, hlc] = await settleAll(
        [decrypting, opening, records.entryInfo(existing, store), params.nextHLC()],
        [zeroBytes, zeroKey],
      )

      try {
        const row: EntryRow = {
          ...existing,
          ...target,
          keyVersion: opened.version,
          hlc,
          provenance: opened.branchID,
          ...getSuite(opened.suite).encryptEntry({
            ...target,
            keyVersion: opened.version,
            entryID: existing.entryID,
            contentKey: opened.contentKey,
            runtime: params.runtime,
            plaintext,
          }),
        }

        if (params.mode === 'local') await store.moveEntry(row)
        else
          await save({
            row,
            store,
            call: request,
            expectedHLC: existing.hlc,
            consumer: request.consumer === undefined ? info.consumer : request.consumer,
          })
      } finally {
        opened.contentKey.fill(0)
        plaintext.fill(0)
      }
    })
  }

  return {
    refreshEntry,
    putEntry,
    deleteEntry,
    reKeyEntry,
    async updateEntry(request: EntryUpdateParams): Promise<void> {
      if ((await update(request, 'updateEntry')) !== 'updated') throw new VaultNotFound()
    },
    async updateEntryIfPresent(request: EntryUpdateParams): Promise<'updated' | 'absent'> {
      const result = await update(request, 'updateEntryIfPresent')

      if (result === 'superseded') throw new VaultWriteConflict()

      return result
    },
    updateEntryIfUnchanged: (
      request: EntryUpdateParams & { expectedHLC: string },
    ): Promise<UpdateEntryResult> => {
      return update(request, 'updateEntryIfUnchanged')
    },
  }
}
