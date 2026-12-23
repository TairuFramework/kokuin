import type { Kysely } from '@hozon/db'
import { chunk, withStoreTransaction } from '@hozon/db'
import type {
  RecordDecision,
  RecordKey,
  RecordStoreAdapter,
  SignedRecord,
  VerifiedRecordOp,
} from '@kokuin/records'
import {
  recordClaimDigest,
  recordKeyText,
  recordPayloadMatches,
  verifySignedRecord,
} from '@kokuin/records'
import { decodeSignedToken } from '@kokuin/token'
import { decodeVaultRecord, VAULT_RECORD_TYPES } from '@kokuin/vault'

import { PARAMETER_BUDGET } from './batch.js'
import type { VaultDatabase } from './record-context.js'
import type { VaultRecordsTables, VaultRecordTable } from './record-tables.js'
import type { VaultRecordCopyPersistenceParams, VaultRecordsParams } from './records.js'
import type { VaultMethods } from './records-methods.js'
import type { VaultStoreAPI } from './types.js'
import { isVaultError } from './vault-error.js'

export type VaultRecordRowErrorParams = RecordKey & { cause?: unknown }

export class VaultRecordRowError extends Error {
  #type: string
  #id: string
  constructor(key: VaultRecordRowErrorParams) {
    super(`Stored vault record ${key.type} ${key.id} is corrupt`, { cause: key.cause })
    this.name = 'VaultRecordRowError'
    this.#type = key.type
    this.#id = key.id
  }
  get type(): string {
    return this.#type
  }
  get id(): string {
    return this.#id
  }
}

export type CheckedRecord = {
  copy: SignedRecord
  op: VerifiedRecordOp
}

export type HeldLock = { release: () => void; task: Promise<void> }

export type Bound = VaultDatabase & {
  opKind: string
  methods: VaultMethods | undefined
  params: VaultRecordsParams
  store: VaultStoreAPI
  locks?: Array<HeldLock>
  domainChecked?: boolean
}

export const GET_MANY_CHUNK = 160

export const boundAdapters = new WeakMap<RecordStoreAdapter, Bound>()
export const acceptedKinds = new WeakMap<VaultStoreAPI, string>()

export function supported(type: string): boolean {
  return (VAULT_RECORD_TYPES as ReadonlyArray<string>).includes(type)
}

export function json(value: unknown): unknown {
  return typeof value === 'string' ? JSON.parse(value) : value
}

export function groupRows(rows: Array<VaultRecordTable>): Map<string, Array<VaultRecordTable>> {
  const groups = new Map<string, Array<VaultRecordTable>>()

  for (const row of rows) {
    const key = recordKeyText(row)
    const group = groups.get(key) ?? []

    group.push(row)
    groups.set(key, group)
  }

  return groups
}

export type DeleteCopiesParams = {
  bound: Bound
  key: RecordKey
  opHashes: Array<string>
}

export async function deleteCopies({ bound, key, opHashes }: DeleteCopiesParams): Promise<void> {
  for (const part of chunk(opHashes, PARAMETER_BUDGET - 3)) {
    const removed = await bound.db
      .deleteFrom('vault_records')
      .where('type', '=', key.type)
      .where('owner', '=', key.owner)
      .where('id', '=', key.id)
      .where('op_hash', 'in', part)
      .returningAll()
      .execute()

    for (const row of removed.sort((a, b) => a.op_hash.localeCompare(b.op_hash)))
      await bound.params.copyPersistence?.removeCopy({
        provider: bound.context.provider,
        key: { type: row.type, owner: row.owner, id: row.id },
        opHash: row.op_hash,
      })
  }
}

export function copyPersistenceParams(
  row: VaultRecordTable,
  bound: Bound,
): VaultRecordCopyPersistenceParams {
  const issuerDID = decodeSignedToken(row.op_jwt).payload.iss

  if (typeof issuerDID !== 'string') throw new VaultRecordRowError(row)

  return {
    provider: bound.context.provider,
    key: { type: row.type, owner: row.owner, id: row.id },
    opHash: row.op_hash,
    issuerDID,
  }
}

export function whereKey(db: Kysely<VaultRecordsTables>, key: RecordKey) {
  return db
    .selectFrom('vault_records')
    .selectAll()
    .where('type', '=', key.type)
    .where('owner', '=', key.owner)
    .where('id', '=', key.id)
}

export async function assertDomain(bound: Bound): Promise<void> {
  if (bound.domainChecked === true) return

  const row = await withStoreTransaction(bound.db, (db) => {
    return db.selectFrom('vault_record_domain').selectAll().executeTakeFirst()
  })

  if (row === undefined)
    throw new Error('Initialise the vault operation kind outside caller transactions')

  if (row.op_kind !== bound.opKind)
    throw new TypeError('Vault records store belongs to another operation kind')

  bound.domainChecked = true
}

export async function checked(row: VaultRecordTable, bound: Bound): Promise<CheckedRecord | null> {
  const key = { type: row.type, owner: row.owner, id: row.id }

  let copy: SignedRecord
  let meta: unknown
  try {
    if (row.deleted !== 0 && row.deleted !== 1) throw new Error('invalid deleted flag')
    const payload = row.payload === null ? null : new Uint8Array(row.payload)
    if ((row.deleted === 1) !== (payload === null)) throw new Error('invalid payload liveness')
    meta = json(row.meta)
    if (meta === null || typeof meta !== 'object' || Array.isArray(meta))
      throw new Error('invalid metadata')
    copy = { ...key, hlc: row.hlc, opJWT: row.op_jwt, opHash: row.op_hash, payload }
  } catch (cause) {
    // biome-ignore lint/style/useErrorCause: the constructor forwards cause
    throw new VaultRecordRowError({ ...key, cause })
  }
  const op = await verifySignedRecord({
    record: copy,
    opKind: bound.opKind,
    methods: bound.methods,
    crypto: bound.params?.crypto,
    yield: bound.params.yield,
  })
  if (op === null) return null
  if (
    !(await recordPayloadMatches({ record: copy, claim: op.claim, ...bound.params })) ||
    row.payload_digest !== op.claim.payloadDigest ||
    row.deleted !== Number(op.claim.deleted) ||
    (await recordClaimDigest({
      claim: { ...op.claim, meta: meta as Record<string, unknown> },
      ...bound.params,
    })) !== op.contentDigest
  )
    throw new VaultRecordRowError(key)
  if (!op.claim.deleted) {
    try {
      await decodeVaultRecord({ record: copy, recordMeta: op.claim.meta, ...bound.params })
    } catch (cause) {
      if (!isVaultError(cause, 'VAULT_RECORD_PAYLOAD_INVALID')) throw cause
      // biome-ignore lint/style/useErrorCause: the constructor forwards cause
      throw new VaultRecordRowError({ ...key, cause })
    }
  }
  return { copy, op }
}

export async function decision(
  rows: Array<VaultRecordTable>,
  bound: Bound,
): Promise<RecordDecision | null> {
  const copies: Array<SignedRecord> = []
  let selected: { contentDigest: string; decisionHLC: string } | undefined
  let failure: unknown
  const results = await Promise.allSettled(rows.map((row) => checked(row, bound)))

  for (const result of results) {
    if (result.status === 'rejected') {
      failure ??= result.reason
      continue
    }

    const value = result.value

    if (value === null) continue

    const contentDigest = value.op.contentDigest
    const decisionHLC =
      typeof value.op.claim.meta.version === 'string'
        ? value.op.claim.meta.version
        : value.op.claim.hlc

    if (
      selected !== undefined &&
      (selected.contentDigest !== contentDigest || selected.decisionHLC !== decisionHLC)
    )
      throw new VaultRecordRowError(value.copy)

    selected = { contentDigest, decisionHLC }
    copies.push(value.copy)
  }

  if (selected === undefined) {
    if (failure !== undefined) throw failure

    if (rows[0] !== undefined) throw new VaultRecordRowError(rows[0])

    return null
  }

  const first = copies[0]

  if (first === undefined) return null

  return {
    key: { type: first.type, owner: first.owner, id: first.id },
    ...selected,
    copies: copies.sort((a, b) => a.opHash.localeCompare(b.opHash)),
  }
}

export function values(record: SignedRecord, op: VerifiedRecordOp, bound: Bound): VaultRecordTable {
  return {
    type: record.type,
    owner: record.owner,
    id: record.id,
    hlc: record.hlc,
    op_jwt: record.opJWT,
    op_hash: record.opHash,
    payload:
      record.payload === null ? null : (bound.adapter.encodeBinary(record.payload) as Uint8Array),
    payload_digest: op.claim.payloadDigest,
    deleted: Number(op.claim.deleted),
    meta: bound.adapter.encodeJSON(op.claim.meta) as Record<string, unknown>,
  }
}
