import type * as Token from '@kokuin/token'
import {
  createSigningIdentityForDID,
  type DIDMethodResolverResolveParams,
  type MethodRegistry,
  normalizeDID,
  randomIdentity,
  type SigningIdentity,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { HLC } from '@sozai/hlc'
import { afterEach, describe, expect, test, vi } from 'vitest'

import {
  applyRecordChunk,
  createRecordVerifier,
  type RecordDecisionMap,
  type RecordKey,
  type RecordStoreAdapter,
  recordKeyText,
  recordPayloadDigest,
  type SignedRecord,
  signRecordOp,
  verifyRecordOp,
} from '../src/index.js'
import { decisionOf } from './decision-fixture.js'

const verifications = vi.hoisted(() => ({ count: 0 }))

vi.mock('@kokuin/token', async (importOriginal) => {
  const actual = await importOriginal<typeof Token>()
  return {
    ...actual,
    verifyToken: new Proxy(actual.verifyToken, {
      apply(target, self, args) {
        verifications.count += 1
        return Reflect.apply(target, self, args)
      },
    }),
  }
})

const TEST_OP_KIND = 'test/record-op'

const NOW = Date.now()

function resolvedIdentity() {
  const privateKey = ed25519.utils.randomSecretKey()
  const publicKey = ed25519.getPublicKey(privateKey)
  const identity = createSigningIdentityForDID({
    id: 'did:recordtest:writer',
    alg: 'EdDSA',
    privateKey,
    publicKey,
  })
  const removed = new Set<string>()
  const resolve = vi.fn(async ({ did }: DIDMethodResolverResolveParams) => {
    if (removed.has(did)) throw new Error(`Key removed: ${did}`)
    if (did !== identity.id) throw new Error(`Unknown DID: ${did}`)
    return { alg: 'EdDSA' as const, publicKey }
  })
  const registry: MethodRegistry = [{ method: 'recordtest', resolve }]
  return { identity, registry, resolve, removed }
}

async function makeRecord(
  identity: SigningIdentity,
  id: string,
  options: { owner?: string; wallTime?: number } = {},
): Promise<SignedRecord> {
  const payload = new Uint8Array([1])
  const claim = {
    type: 'test.value',
    id,
    owner: options.owner ?? normalizeDID(identity.id),
    hlc: HLC.serialize({ wallTime: options.wallTime ?? NOW, counter: 0, nodeID: identity.id }),
    payloadDigest: await recordPayloadDigest({ payload }),
    deleted: false,
    meta: { label: id },
  }
  const signed = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
  return { type: claim.type, id, owner: claim.owner, hlc: claim.hlc, payload, ...signed }
}

function storeOf(initial: ReadonlyArray<SignedRecord>): RecordStoreAdapter {
  const rows = new Map(initial.map((record) => [recordKeyText(record), record]))
  const store: RecordStoreAdapter = {
    transaction: async (fn) => await fn(store),
    get: async (key: RecordKey) => {
      const record = rows.get(recordKeyText(key))
      return record === undefined ? null : decisionOf(record)
    },
    getMany: async (keys) => {
      const decisions: RecordDecisionMap = new Map()
      for (const key of keys) {
        const record = rows.get(recordKeyText(key))
        if (record !== undefined) decisions.set(recordKeyText(key), decisionOf(record))
      }
      return decisions
    },
    list: async () => [],
    putCopy: async (record) => {
      rows.set(recordKeyText(record), record)
    },
    pruneCopy: async () => {},
  }
  return store
}

describe('record op verification memo', () => {
  afterEach(() => {
    verifications.count = 0
  })

  test('a self-certifying op verifies once across calls, and each call gets its own copy', async () => {
    const record = await makeRecord(randomIdentity(), 'a')
    const first = await verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND })
    if (first === null) throw new Error('expected a verified op')
    expect(() => {
      first.claim.meta.label = 'changed'
    }).toThrow(TypeError)
    const second = await verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND })

    expect(verifications.count).toBe(1)
    expect(second?.claim.meta.label).toBe('a')
    expect(second?.opHash).toBe(record.opHash)
  })

  test('another op kind, a refusal and a registry-resolved issuer are never answered from memory', async () => {
    const { identity, registry, resolve } = resolvedIdentity()
    const record = await makeRecord(identity, 'a')

    expect(
      await verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND, methods: registry }),
    ).not.toBeNull()
    expect(
      await verifyRecordOp({ opJWT: record.opJWT, opKind: 'test/other-kind', methods: registry }),
    ).toBeNull()
    expect(
      await verifyRecordOp({ opJWT: record.opJWT, opKind: 'test/other-kind', methods: registry }),
    ).toBeNull()
    expect(
      await verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND, methods: registry }),
    ).not.toBeNull()
    expect(
      await verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND, methods: registry }),
    ).not.toBeNull()
    expect(verifications.count).toBe(5)
    expect(resolve).toHaveBeenCalledTimes(5)
  })

  test('a scoped verifier checks each token once, whatever the issuer, and binds the record', async () => {
    const { identity, registry, resolve } = resolvedIdentity()
    const record = await makeRecord(identity, 'a')
    const verify = createRecordVerifier({ opKind: TEST_OP_KIND, methods: registry })

    expect(await verify(record)).not.toBeNull()
    expect(await verify(record)).not.toBeNull()
    expect(await verify({ ...record, id: 'b' })).toBeNull()
    expect(verifications.count).toBe(1)
    expect(resolve).toHaveBeenCalledTimes(1)
  })

  test('apply verifies a registry-resolved token once before the locks and once under them', async () => {
    const { identity, registry, resolve } = resolvedIdentity()
    const records = await Promise.all(['a', 'b', 'c'].map(async (id) => makeRecord(identity, id)))
    const apply = async () => {
      return await applyRecordChunk({
        opKind: TEST_OP_KIND,
        records,
        store: storeOf(records),
        types: new Map([
          [
            'test.value',
            {
              type: 'test.value',
              policy: { kind: 'lww' },
              dependsOn: [],
              authorize: async () => true,
              dependencies: () => [],
            },
          ],
        ]),
        nowMS: NOW,
        maxDriftMS: 60_000,
        receiveClock: () => {},
        methods: registry,
        resolveController: async () => null,
        verifyCapability: async () => false,
      })
    }

    expect(await apply()).toEqual({ applied: 0, parked: [], rejected: [], conflicts: [] })
    expect(verifications.count).toBe(6)
    expect(resolve).toHaveBeenCalledTimes(6)
    await apply()
    expect(verifications.count).toBe(12)
    expect(resolve).toHaveBeenCalledTimes(12)
  })

  test('a resolved key removed between the pre-lock read and the lock is not honoured', async () => {
    const { identity: writer, registry, resolve, removed } = resolvedIdentity()
    const owner = randomIdentity()
    const stored = await makeRecord(writer, 'a', { owner: normalizeDID(owner.id) })
    const incoming = await makeRecord(owner, 'a', { wallTime: NOW - 1000 })
    const store = storeOf([stored])
    store.lock = async () => {
      expect(resolve).toHaveBeenCalledTimes(1)
      await expect(resolve.mock.results[0]?.value).resolves.toEqual({
        alg: 'EdDSA',
        publicKey: writer.publicKey,
      })
      removed.add(writer.id)
    }
    const result = await applyRecordChunk({
      opKind: TEST_OP_KIND,
      records: [incoming],
      store,
      types: new Map([
        [
          'test.value',
          {
            type: 'test.value',
            policy: { kind: 'lww' },
            dependsOn: [],
            authorize: async () => true,
            dependencies: () => [],
            lockKeys: ({ incoming: record }) => [{ type: record.type, key: record.id }],
          },
        ],
      ]),
      nowMS: NOW,
      maxDriftMS: 60_000,
      receiveClock: () => {},
      methods: registry,
      resolveController: async () => null,
      verifyCapability: async () => false,
    })

    expect(result).toEqual({ applied: 1, parked: [], rejected: [], conflicts: [] })
    expect(resolve).toHaveBeenCalledTimes(2)
    expect(resolve.mock.calls.map(([{ did }]) => did)).toEqual([writer.id, writer.id])
    await expect(resolve.mock.results[1]?.value).rejects.toThrow(`Key removed: ${writer.id}`)
  })
})
