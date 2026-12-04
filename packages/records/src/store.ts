import type { RecordDecision } from './decision.js'
import { settleLimited } from './limit.js'
import type { RecordKey, SignedRecord } from './record.js'

export type RecordLockKey = { type: string; key: string }

export type RecordDecisionMap = Map<string, RecordDecision>

export type RecordStoreAdapter = {
  isTransaction?: boolean
  transaction<TResult>(fn: (tx: RecordStoreAdapter) => Promise<TResult>): Promise<TResult>
  get(key: RecordKey): Promise<RecordDecision | null>
  getMany?(keys: ReadonlyArray<RecordKey>): Promise<RecordDecisionMap>
  list(types: ReadonlyArray<string>): Promise<Array<RecordDecision>>
  listByGroup?(params: RecordStoreAdapterListByGroupParams): Promise<Array<RecordDecision>>
  putCopy(record: SignedRecord): Promise<void>
  pruneCopy(params: RecordStoreAdapterPruneCopyParams): Promise<void>
  lock?(keys: ReadonlyArray<RecordLockKey>): Promise<void>
  adapterForType?(type: string): RecordStoreAdapter | null
}

export function recordKeyText(key: RecordKey): string {
  return JSON.stringify([key.type, key.owner, key.id])
}

export type GetRecordDecisionsParams = { store: RecordStoreAdapter; keys: ReadonlyArray<RecordKey> }

export async function getRecordDecisions({
  keys,
  store,
}: GetRecordDecisionsParams): Promise<RecordDecisionMap> {
  const unique = new Map<string, RecordKey>()
  for (const key of keys) {
    const text = recordKeyText(key)
    if (!unique.has(text)) unique.set(text, key)
  }
  if (unique.size === 0) return new Map()
  if (store.getMany !== undefined) return await store.getMany([...unique.values()])
  const entries = [...unique]
  const found = await settleLimited(entries, ([, key]) => store.get(key))
  const decisions: RecordDecisionMap = new Map()
  for (const [index, [text]] of entries.entries()) {
    const result = found[index]
    if (result === undefined) continue
    if (result.status === 'rejected') throw result.reason
    if (result.value != null) decisions.set(text, result.value)
  }
  return decisions
}

export type RecordStoreAdapterListByGroupParams = { type: string; groupID: string }

export type RecordStoreAdapterPruneCopyParams = { key: RecordKey; signerDID: string }
