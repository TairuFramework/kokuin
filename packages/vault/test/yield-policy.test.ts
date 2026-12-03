import { type RecordClaim, recordClaimDigest } from '@kokuin/records'
import { normalizeDID, randomIdentity } from '@kokuin/token'
import type * as SozaiAsync from '@sozai/async'
import { fromB64U, toUTF } from '@sozai/codec'
import { beforeEach, expect, test, vi } from 'vitest'

import { vaultKeyVersionReader, vaultRecordTypes } from '../src/index.js'
import { chain, memoryStore, OP_KIND } from './record-fixture.js'

const timers = vi.hoisted(() =>
  vi.fn((callback: () => void) => {
    setTimeout(callback, 0)
  }),
)
vi.mock('@sozai/async', async (importOriginal) => {
  const original = await importOriginal<typeof SozaiAsync>()
  return {
    ...original,
    maybeYield: original.createYielder({ budgetMs: 0, schedule: timers }).maybeYield,
  }
})
function resetTimers() {
  timers.mockClear()
}
beforeEach(resetTimers)

test('vault key version reads forward yield and preserve invalid record refusal', async () => {
  for (const invalid of [false, true]) {
    for (const policy of [{ yield: false }, {}]) {
      const signer = randomIdentity()
      const f = await chain(signer)
      const digest = await recordClaimDigest({
        claim: JSON.parse(
          toUTF(fromB64U(JSON.parse(toUTF(fromB64U(f.key.opJWT.split('.')[1] as string))).claim)),
        ) as RecordClaim,
      })
      const decision = {
        key: { type: f.key.type, owner: f.owner, id: f.keyID },
        decisionHLC: f.key.hlc,
        contentDigest: digest,
        copies: [f.key],
      }
      const store = {
        get: async () => ({
          ...decision,
          copies: [invalid ? { ...f.key, opHash: 'wrong' } : f.key],
        }),
        list: async () => [],
        putCopy: async () => {},
        pruneCopy: async () => {},
        transaction: async () => {
          throw new Error('unused')
        },
      }
      const read = vaultKeyVersionReader({ store, opKind: OP_KIND, ...policy })
      resetTimers()
      expect(await read({ owner: f.owner, keyID: f.keyID })).toBe(invalid ? null : 1)
      expect(timers.mock.calls.length > 0).toBe(policy.yield !== false)
    }
  }
})

test('a scope yield accessor follows the current store without changing verification', async () => {
  const signer = randomIdentity()
  let f = await chain(signer)
  let digest = await recordClaimDigest({
    claim: JSON.parse(
      toUTF(fromB64U(JSON.parse(toUTF(fromB64U(f.key.opJWT.split('.')[1] as string))).claim)),
    ) as RecordClaim,
  })
  let policy = true
  const read = vaultKeyVersionReader({
    opKind: OP_KIND,
    get yield() {
      return policy
    },
    store: {
      get: async () => ({
        key: { type: f.key.type, owner: f.owner, id: f.keyID },
        decisionHLC: f.key.hlc,
        contentDigest: digest,
        copies: [f.key],
      }),
      list: async () => [],
      putCopy: async () => {},
      pruneCopy: async () => {},
      transaction: async () => {
        throw new Error('unused')
      },
    },
  })
  for (const scoped of [false, true, false]) {
    policy = scoped
    f = await chain(randomIdentity())
    digest = await recordClaimDigest({
      claim: JSON.parse(
        toUTF(fromB64U(JSON.parse(toUTF(fromB64U(f.key.opJWT.split('.')[1] as string))).claim)),
      ) as RecordClaim,
    })
    resetTimers()
    expect(await read({ owner: f.owner, keyID: f.keyID })).toBe(1)
    expect(timers.mock.calls.length > 0).toBe(scoped)
  }
})

for (const captured of [undefined, true, false]) {
  for (const override of [undefined, false, true]) {
    test(`vault record hooks: captured=${captured}, override=${override}`, async () => {
      for (const allowed of [true, false]) {
        const signer = randomIdentity()
        const f = await chain(signer)
        const { store, hooks } = memoryStore()
        const claim = JSON.parse(
          toUTF(fromB64U(JSON.parse(toUTF(fromB64U(f.key.opJWT.split('.')[1] as string))).claim)),
        ) as RecordClaim
        const op = {
          issuer: normalizeDID(signer.id),
          claim,
          opHash: f.key.opHash,
          contentDigest: await recordClaimDigest({ claim }),
        }
        const types = vaultRecordTypes({
          ...hooks,
          authority: { authorize: async () => allowed },
          opKind: OP_KIND,
          yield: captured,
        })
        const key = types.get('vault.key')
        if (key?.visibleTo === undefined) throw new Error('Missing key hooks')
        resetTimers()
        expect(
          await key.authorize({
            op,
            ctx: {
              record: f.key,
              stored: null,
              store,
              yield: override,
              resolveController: async () => null,
              verifyCapability: async () => false,
            },
          }),
        ).toBe(allowed)
        expect.soft(timers.mock.calls.length > 0).toBe((override ?? captured) !== false)
        const cold = await chain(randomIdentity())
        resetTimers()
        expect(
          await key.visibleTo({
            record: cold.key,
            ctx: {
              opKind: OP_KIND,
              yield: override,
              store,
              requester: { peerDID: cold.owner, controllerDID: null },
              proofs: [],
              holderTypes: types,
              authorizeProof: async () => true,
              currentKeyVersion: async () => 1,
              isGroupMember: async () => false,
            },
          }),
        ).toBe(allowed)
        expect.soft(timers.mock.calls.length > 0).toBe((override ?? captured) !== false)
      }
    })
  }
}
