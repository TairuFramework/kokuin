import { encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { foldEpochDetailed, UNKNOWN_MEMBER } from '../src/epoch.js'
import type { EpochSigner } from '../src/epoch-events.js'
import { createAdd, createRemove, createRenew, createRevoke } from '../src/epoch-events.js'
import { createInception, createRotate, didFromInception } from '../src/events.js'
import { foldLog, type KeyState, snapshotOf } from '../src/fold.js'
import type { ControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'
import { MEMBER_NOT_HISTORIC, resolverOver } from '../src/state-resolver.js'
import { chainHead } from './chain-head.js'
import { memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const seed = new Uint8Array(32).fill(7)
const icp = await createInception({ seed, profile: 0 })
const did = didFromInception(icp.event)
const root: EpochSigner = { root: { seed, profile: 0 } }
function member(fill: number, add: string) {
  const privateKey = new Uint8Array(32).fill(fill)
  const key = encodePublicKey({ publicKey: ed25519.getPublicKey(privateKey), alg: 'EdDSA' })
  return { privateKey, entry: { did: memberDID(key), key, add, lease: 100 } }
}
const old = member(31, 'old-add')
const live = member(32, 'live-add')
const settled = await createRotate({
  seed,
  profile: 0,
  did,
  prior: icp.event,
  state: await chainHead(did, [icp]),
  snapshot: { members: [live.entry], removed: [old.entry], deny: [] },
})
const chain = [icp, settled]
async function folded(log: ControllerLog) {
  const result = await foldLog({ did, input: log })
  if (!result.ok) throw new Error(result.reason)
  return result
}
const anchor = await folded({ chain, events: [] })
const base = { did, head: anchor.head, parents: [anchor.head.epoch] }

describe('settled tombstones and epoch compatibility', () => {
  test('a live member can deny a tombstoned DID and revoke its historic evidence', async () => {
    const revoke = await createRevoke({
      ...base,
      signer: {
        member: {
          authorityPrivateKey: memberAuthorityPrivateKey(live.entry.key),
          add: live.entry.add,
        },
      },
      target: old.entry.did,
    })
    const log = { chain, events: [revoke] }
    const result = await folded(log)
    expect(result.applied).toEqual([digestOf(revoke.event)])
    expect(result.rejected).toBe(0)
    expect([...result.head.deny]).toEqual([old.entry.did])
    expect(result.head.members.has(old.entry.add)).toBe(false)
    const checkpoint = await createRotate({
      seed,
      profile: 0,
      did,
      prior: settled.event,
      state: result.head,
      snapshot: snapshotOf({ state: result.head }),
    })
    for (const presented of [log, { chain: [...chain, checkpoint], events: [] }]) {
      const resolver = createControllerResolver({ loadLog: async () => presented })
      for (const view of [resolver, resolver.frozen()]) {
        await expect(
          view.resolveMemberHistoric?.({
            subject: did,
            member: { did: old.entry.did, add: old.entry.add, gen: 0 },
          }),
        ).rejects.toThrow(MEMBER_NOT_HISTORIC)
      }
    }
  })

  test.each(['ren', 'rmv'] as const)(
    'root %s of a tombstoned add has no causal member target',
    async (type) => {
      const params = { ...base, signer: root, add: old.entry.add }
      const event =
        type === 'ren' ? await createRenew({ ...params, lease: 101 }) : await createRemove(params)
      const result = await foldEpochDetailed({ did, chainStates: anchor.states, events: [event] })
      if (!result.ok) throw new Error(result.reason)
      expect(result.applied).toEqual([])
      expect(result.rejected).toBe(1)
      expect(result.reasons.get(digestOf(event.event))).toBe(UNKNOWN_MEMBER)
    },
  )

  test.each(['ren', 'rmv', 'rev'] as const)(
    'a tombstoned signer cannot authorise %s',
    async (type) => {
      const params = {
        ...base,
        signer: {
          member: {
            authorityPrivateKey: memberAuthorityPrivateKey(old.entry.key),
            add: old.entry.add,
          },
        },
      }
      const event =
        type === 'ren'
          ? await createRenew({ ...params, add: live.entry.add, lease: 101 })
          : type === 'rmv'
            ? await createRemove({ ...params, add: live.entry.add })
            : await createRevoke({ ...params, target: 'did:key:zEdge' })
      const result = await foldEpochDetailed({ did, chainStates: anchor.states, events: [event] })
      if (!result.ok) throw new Error(result.reason)
      expect(result.applied).toEqual([])
      expect(result.rejected).toBe(1)
      expect(result.reasons.get(digestOf(event.event))).toBe(
        'signer is not a member of the causal state',
      )
      expect([...result.head.members]).toEqual([...anchor.head.members])
      expect([...result.head.deny]).toEqual([])
    },
  )
})

describe('caller-built states without tombstones', () => {
  const { tombstones: _tombstones, ...fields } = anchor.head
  const head: KeyState = fields
  const callerBase = { ...base, head }

  test('snapshotOf preserves the old snapshot output', () => {
    expect(snapshotOf({ state: head })).toEqual({ members: [live.entry], deny: [] })
  })

  test('every epoch builder preserves its event and signature output', async () => {
    const params = { seed, profile: 0, member: member(33, 'new-add').entry }
    expect(await createAdd({ ...callerBase, ...params })).toEqual(
      await createAdd({ ...base, ...params }),
    )
    expect(
      await createRenew({ ...callerBase, signer: root, add: live.entry.add, lease: 101 }),
    ).toEqual(await createRenew({ ...base, signer: root, add: live.entry.add, lease: 101 }))
    expect(await createRemove({ ...callerBase, signer: root, add: live.entry.add })).toEqual(
      await createRemove({ ...base, signer: root, add: live.entry.add }),
    )
    expect(await createRevoke({ ...callerBase, signer: root, target: old.entry.did })).toEqual(
      await createRevoke({ ...base, signer: root, target: old.entry.did }),
    )
  })

  test('historic resolution treats missing head and chain maps as empty', async () => {
    const resolver = resolverOver(async () => ({ states: [head], head }))
    await expect(
      resolver.resolveMemberHistoric?.({
        subject: did,
        member: { did: live.entry.did, add: live.entry.add, gen: 0 },
      }),
    ).resolves.toMatchObject({ lease: 100, removed: false })
    await expect(
      resolver.resolveMemberHistoric?.({
        subject: did,
        member: { did: old.entry.did, add: old.entry.add, gen: 0 },
      }),
    ).rejects.toThrow(MEMBER_NOT_HISTORIC)
  })
})
