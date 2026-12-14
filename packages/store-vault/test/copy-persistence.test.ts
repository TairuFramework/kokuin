import type { Kysely, StoreDefinition, StoreProvider } from '@hozon/db'
import { sql, withStoreTransaction } from '@hozon/db'
import { NodeSQLiteAdapter } from '@hozon/node-sqlite'
import type { SignedRecord } from '@kokuin/records'
import {
  recordPayloadDigest,
  signRecordOp,
  verifyRecordOp,
  verifySignedRecord,
} from '@kokuin/records'
import type { SigningIdentity } from '@kokuin/token'
import {
  createIdentity,
  createPeer4DocumentMethod,
  decodeSignedToken,
  randomIdentity,
} from '@kokuin/token'
import { createVaultKeyID, encodeVaultRecordPayload, VAULT_OP_KIND } from '@kokuin/vault'
import { ed25519 } from '@noble/curves/ed25519.js'
import { fromUTF, toB64U } from '@sozai/codec'
import { createRuntime } from '@sozai/runtime'
import { afterEach, beforeEach, expect, test } from 'vitest'

import type {
  VaultRecordCopyPersistenceParams,
  VaultRecordCopyRemovalParams,
  VaultRecords,
  VaultRecordsParams,
} from '../src/index.js'
import { createVaultCoordinator, createVaultRecords, getVaultStore } from '../src/index.js'
import type { VaultTestDB } from './cases.js'
import { openVaultTestDB, stamp } from './cases.js'
import { createKEMRecipient } from './kem-fixture.js'

type References = { refs: { op_hash: string; issuer_did: string } }
const references: StoreDefinition<References, Kysely<References>> = {
  name: 'copy-references',
  dependsOn: [],
  migrations: (ctx) => ({
    '0-init': {
      async up(db) {
        await db.schema
          .createTable('refs')
          .addColumn('op_hash', ctx.types.text, (c) => c.primaryKey())
          .addColumn('issuer_did', ctx.types.text, (c) => c.notNull())
          .execute()
      },
      async down(db) {
        await db.schema.dropTable('refs').execute()
      },
    },
  }),
  createAPI: (db) => db,
}

let opened: VaultTestDB
let records: VaultRecords
let signer: Pick<SigningIdentity, 'id' | 'signToken'>
type CopyCall =
  | { action: 'store'; copy: VaultRecordCopyPersistenceParams }
  | { action: 'remove'; copy: VaultRecordCopyRemovalParams }

let calls: Array<CopyCall>
let failure: 'store' | 'remove' | undefined
const sentinel = new Error('copy participant rejected')
let params: VaultRecordsParams

async function referenceDB(provider: StoreProvider): Promise<Kysely<References>> {
  return provider.getStore('copy-references') as Promise<Kysely<References>>
}

async function participate(call: CopyCall) {
  expect(call.copy.provider.isTransactionBound).toBe(true)
  calls.push(call)
  const db = await referenceDB(call.copy.provider)
  await withStoreTransaction(db, async (tx) => {
    if (call.action === 'store') {
      await tx
        .insertInto('refs')
        .values({ op_hash: call.copy.opHash, issuer_did: call.copy.issuerDID })
        .execute()
    } else {
      await tx.deleteFrom('refs').where('op_hash', '=', call.copy.opHash).execute()
    }
  })
  if (failure === call.action) throw sentinel
}

async function key(version = 1): Promise<SignedRecord> {
  const unique = new Uint8Array(16).fill(9)
  const id = await createVaultKeyID({ owner: signer.id, unique })
  const payload = encodeVaultRecordPayload({
    type: 'vault.key',
    payload: { suite: 1, state: 'active' },
  })
  const claim = {
    type: 'vault.key',
    owner: signer.id,
    id,
    hlc: stamp(version),
    payloadDigest: await recordPayloadDigest({ payload }),
    deleted: false,
    meta: { keyID: id, keyUnique: toB64U(unique), version, state: 'active', consumer: {} },
  }
  return {
    type: claim.type,
    owner: claim.owner,
    id: claim.id,
    hlc: claim.hlc,
    payload,
    ...(await signRecordOp({ identity: signer, claim, opKind: VAULT_OP_KIND })),
  }
}

async function put(record: SignedRecord) {
  await records.adapter.transaction((tx) => tx.putCopy(record))
}

async function refs() {
  const db = await referenceDB(opened.db)
  return withStoreTransaction(db, (tx) =>
    tx.selectFrom('refs').selectAll().orderBy('op_hash').execute(),
  )
}

beforeEach(async () => {
  opened = await openVaultTestDB(
    {
      name: 'node:sqlite memory',
      createAdapter: async () => new NodeSQLiteAdapter({ database: ':memory:' }),
      cleanup: async () => {},
    },
    true,
  )
  opened.db.register(references)
  await referenceDB(opened.db)
  signer = randomIdentity()
  calls = []
  failure = undefined
  params = {
    store: opened.store,
    opKind: VAULT_OP_KIND,
    authority: { authorize: async () => true },
    validateConsumerMetadata: async () => true,
    nowMS: () => Date.parse('2026-10-01T01:00:00.000Z'),
    maxDriftMS: 60_000,
    copyPersistence: {
      storeCopy: (copy) => participate({ action: 'store', copy }),
      removeCopy: (copy) => participate({ action: 'remove', copy }),
    },
  }
  records = createVaultRecords(params)
})

afterEach(async () => {
  expect(opened.queries.every((query) => query.parameters.length <= 500)).toBe(true)
  await opened.db.close()
})

test('stores one copy with its scope, hash and stored issuer and commits participant writes', async () => {
  const record = await key()
  await put(record)
  expect(calls).toEqual([
    {
      action: 'store',
      copy: {
        provider: expect.anything(),
        key: { type: record.type, owner: record.owner, id: record.id },
        opHash: record.opHash,
        issuerDID: signer.id,
      },
    },
  ])
  expect((await records.adapter.get(record))?.copies).toEqual([record])
  expect(await refs()).toEqual([{ op_hash: record.opHash, issuer_did: signer.id }])
})

test('replacing a decision removes the old copy before storing the new copy', async () => {
  const old = await key()
  const next = await key(2)
  await put(old)
  calls.length = 0
  await put(next)
  expect(
    calls.map((call) => [
      call.action,
      call.copy.opHash,
      call.action === 'store' ? call.copy.issuerDID : undefined,
    ]),
  ).toEqual([
    ['remove', old.opHash, undefined],
    ['store', next.opHash, signer.id],
  ])
  expect((await records.adapter.get(old))?.copies).toEqual([next])
  expect(await refs()).toEqual([{ op_hash: next.opHash, issuer_did: signer.id }])
})

test('identical re-put does not participate again', async () => {
  const record = await key()
  await put(record)
  calls.length = 0
  await put(record)
  expect(calls).toEqual([])
  expect(await refs()).toEqual([{ op_hash: record.opHash, issuer_did: signer.id }])
})

test('endorsement prunes a malformed stored JWT with copy persistence enabled', async () => {
  const record = await key()
  const malformed = await secondCopy(record)
  const endorsement = await secondCopy(record)
  await put(record)
  await put(malformed)
  await sql`update ${sql.table('vault_records')} set op_jwt = ${'invalid-signature'} where op_hash = ${malformed.opHash}`.execute(
    opened.raw,
  )
  expect((await records.adapter.get(record))?.copies).toEqual([record])
  calls.length = 0

  await put(endorsement)

  expect((await records.adapter.get(record))?.copies.map((copy) => copy.opHash).sort()).toEqual(
    [record.opHash, endorsement.opHash].sort(),
  )
  expect(calls[0]).toEqual({
    action: 'remove',
    copy: {
      provider: expect.anything(),
      key: { type: malformed.type, owner: malformed.owner, id: malformed.id },
      opHash: malformed.opHash,
    },
  })
  expect(calls.map(({ action, copy }) => [action, copy.opHash])).toEqual([
    ['remove', malformed.opHash],
    ['store', endorsement.opHash],
  ])
  expect((await refs()).map((row) => row.op_hash)).toEqual(
    [record.opHash, endorsement.opHash].sort(),
  )
})

async function secondCopy(record: SignedRecord): Promise<SignedRecord> {
  const op = await verifySignedRecord({ record, opKind: VAULT_OP_KIND })
  if (op === null) throw new Error('Invalid fixture')
  return {
    ...record,
    ...(await signRecordOp({ identity: randomIdentity(), claim: op.claim, opKind: VAULT_OP_KIND })),
  }
}

test('pruning removes only the selected signer and repeated or last-copy pruning does nothing', async () => {
  const record = await key()
  const other = await secondCopy(record)
  await put(record)
  await put(other)
  calls.length = 0
  await records.adapter.transaction(async (tx) => {
    await tx.pruneCopy({ key: record, signerDID: signer.id })
    await tx.pruneCopy({ key: record, signerDID: signer.id })
    const op = await verifySignedRecord({ record: other, opKind: VAULT_OP_KIND })
    if (op === null) throw new Error('Invalid fixture')
    await tx.pruneCopy({ key: record, signerDID: op.issuer })
  })
  expect(
    calls.map((call) => [
      call.action,
      call.copy.opHash,
      call.action === 'store' ? call.copy.issuerDID : undefined,
    ]),
  ).toEqual([['remove', record.opHash, undefined]])
  expect((await records.adapter.get(record))?.copies).toEqual([other])
  expect((await refs()).map((row) => row.op_hash)).toEqual([other.opHash])
})

test('failed insertion propagates the same error and rolls back both stores', async () => {
  const record = await key()
  failure = 'store'
  await expect(put(record)).rejects.toBe(sentinel)
  expect(await records.adapter.get(record)).toBeNull()
  expect(await refs()).toEqual([])
  expect(await opened.store.getKey({ ownerDID: record.owner, keyID: record.id })).toBeUndefined()
})

for (const action of ['store', 'remove'] as const) {
  test(`failed replacement ${action} restores the old copy and participant reference`, async () => {
    const old = await key()
    await put(old)
    failure = action
    await expect(put(await key(2))).rejects.toBe(sentinel)
    expect((await records.adapter.get(old))?.copies).toEqual([old])
    expect(await refs()).toEqual([{ op_hash: old.opHash, issuer_did: signer.id }])
  })
}

test('failed pruning restores the removed copy and participant reference', async () => {
  const record = await key()
  await put(record)
  await put(await secondCopy(record))
  const previous = await refs()
  failure = 'remove'
  await expect(
    records.adapter.transaction((tx) => tx.pruneCopy({ key: record, signerDID: signer.id })),
  ).rejects.toBe(sentinel)
  expect((await records.adapter.get(record))?.copies).toHaveLength(2)
  expect(await refs()).toEqual(previous)
})

test('host rollback undoes successful copy and participant writes', async () => {
  const record = await key()
  await expect(
    opened.db.withTransaction(async (provider) => {
      const scoped = createVaultRecords({ ...params, store: await getVaultStore(provider) })
      await scoped.apply({ records: [record] })
      expect((await scoped.adapter.get(record))?.copies).toEqual([record])
      throw sentinel
    }),
  ).rejects.toBe(sentinel)
  expect(calls).toHaveLength(1)
  expect(await records.adapter.get(record)).toBeNull()
  expect(await refs()).toEqual([])
})

test('replicated coordinator writes use the same transactional participant', async () => {
  const identity = await createKEMRecipient()
  let counter = 100
  const coordinator = createVaultCoordinator({
    mode: 'replicated',
    store: opened.store,
    principal: signer.id,
    identity,
    signer,
    runtime: createRuntime(),
    authority: params.authority,
    nextHLC: async () => stamp(++counter),
    records: params,
  })
  await coordinator.createKey({ ownerDID: identity.id })
  const copies = (
    await coordinator.records.adapter.list(['vault.key', 'vault.key-branch', 'vault.wrapping'])
  ).flatMap((decision) => decision.copies)
  expect(copies.length).toBeGreaterThan(0)
  expect(calls.map(({ copy }) => copy.opHash).sort()).toEqual(
    copies.map((copy) => copy.opHash).sort(),
  )
  expect((await refs()).map((row) => row.op_hash)).toEqual(copies.map((copy) => copy.opHash).sort())
})

test('replacement removes every prior signer copy exactly once', async () => {
  const old = await key()
  const other = await secondCopy(old)
  await put(old)
  await put(other)
  calls.length = 0
  const next = await key(2)
  await put(next)
  expect(
    calls
      .filter(({ action }) => action === 'remove')
      .map(({ copy }) => copy.opHash)
      .sort(),
  ).toEqual([old.opHash, other.opHash].sort())
  expect(calls.map(({ action }) => action)).toEqual(['remove', 'remove', 'store'])
  expect(await refs()).toEqual([{ op_hash: next.opHash, issuer_did: signer.id }])
})

test('apply propagates participant failure and rolls back the copy and reference', async () => {
  const record = await key()
  failure = 'store'
  await expect(records.apply({ records: [record] })).rejects.toBe(sentinel)
  expect(await records.adapter.get(record)).toBeNull()
  expect(await refs()).toEqual([])
})

test('coordinator participant failure rolls back the whole signed write', async () => {
  const identity = await createKEMRecipient()
  let counter = 100
  const coordinator = createVaultCoordinator({
    mode: 'replicated',
    store: opened.store,
    principal: signer.id,
    identity,
    signer,
    runtime: createRuntime(),
    authority: params.authority,
    nextHLC: async () => stamp(++counter),
    records: params,
  })
  failure = 'store'
  await expect(coordinator.createKey({ ownerDID: identity.id })).rejects.toBe(sentinel)
  expect(
    await coordinator.records.adapter.list(['vault.key', 'vault.key-branch', 'vault.wrapping']),
  ).toEqual([])
  expect(await opened.store.listKeys(identity.id)).toEqual([])
  expect(await refs()).toEqual([])
})

test('same-signer compaction removes the larger hash and ignores its later re-put', async () => {
  const identity = randomIdentity()
  signer = identity
  const record = await key()
  const token = decodeSignedToken(record.opJWT)
  const header = toB64U(fromUTF(JSON.stringify(token.header, null, 2)))
  const payload = record.opJWT.split('.')[1]
  const data = `${header}.${payload}`
  const opJWT = `${data}.${toB64U(ed25519.sign(fromUTF(data), identity.privateKey))}`
  const alternate = await verifyRecordOp({ opJWT, opKind: VAULT_OP_KIND })
  if (alternate === null) throw new Error('Invalid alternate fixture')
  const pair = [record, { ...record, opJWT, opHash: alternate.opHash }].sort((a, b) =>
    a.opHash < b.opHash ? -1 : 1,
  )
  const [lower, higher] = pair
  if (lower === undefined || higher === undefined) throw new Error('Missing fixture copies')
  expect(lower.opHash).not.toBe(higher.opHash)
  await put(higher)
  calls.length = 0
  await put(lower)
  expect(calls.map(({ action, copy }) => [action, copy.opHash])).toEqual([
    ['remove', higher.opHash],
    ['store', lower.opHash],
  ])
  calls.length = 0
  await put(higher)
  expect(calls).toEqual([])
  expect((await records.adapter.get(lower))?.copies).toEqual([lower])
  expect(await refs()).toEqual([{ op_hash: lower.opHash, issuer_did: signer.id }])
})

test('peer4 copy persistence receives the short-form issuer stored in the signed operation', async () => {
  const identity = await createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  signer = identity
  records = createVaultRecords({
    ...params,
    methods: [createPeer4DocumentMethod({ load: async () => identity.longForm })],
  })
  const record = await key()
  await put(record)
  expect(calls).toHaveLength(1)
  const call = calls[0]
  expect(call?.action === 'store' ? call.copy.issuerDID : undefined).toBe(identity.id)
  expect(identity.id).not.toBe(identity.longForm)
  expect(await refs()).toEqual([{ op_hash: record.opHash, issuer_did: identity.id }])
})
