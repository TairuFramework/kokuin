import { encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { beforeEach, describe, expect, test, vi } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { TOO_MANY_FAILED_SIGNATURES } from '../src/epoch.js'
import type * as epochEventsModule from '../src/epoch-events.js'
import type { VerifyEpochSignatureParams } from '../src/epoch-events.js'
import { createRevoke, type EpochEvent } from '../src/epoch-events.js'
import {
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
  type MemberEntry,
  type SignedEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { authoritativeLog, createMemoryLogStore } from '../src/history.js'
import { MAX_FAILED_SIGNATURES } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'
import { chainHead } from './chain-head.js'
import { memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const checks = vi.hoisted(() => ({ count: 0 }))
vi.mock('../src/epoch-events.js', async (importOriginal) => {
  const actual = await importOriginal<typeof epochEventsModule>()
  return {
    ...actual,
    verifyEpochSignature: async (params: VerifyEpochSignatureParams) => {
      checks.count++
      return await actual.verifyEpochSignature(params)
    },
  }
})

const seed = new Uint8Array(32).fill(5)
const profile = 0
const inception = await createInception({ seed, profile })
const did = didFromInception(inception.event)

const memberSecret = new Uint8Array(32).fill(21)
const memberKey = encodePublicKey({ publicKey: ed25519.getPublicKey(memberSecret), alg: 'EdDSA' })
const member: MemberEntry = {
  did: memberDID(memberKey),
  key: memberKey,
  add: digestOf('the add that admitted the member'),
  lease: 1_900_000_000,
}
const rot = await createRotate({
  seed,
  profile,
  did,
  prior: inception.event,
  state: await chainHead(did, [inception]),
  snapshot: { members: [member], deny: [] },
})
const chain: Array<SignedEvent> = [inception, rot]
const folded = await foldLog({ did, input: { chain, events: [] } })
if (!folded.ok) {
  throw new Error(`fixture chain does not fold: ${folded.reason}`)
}
const head = folded.head

async function revoke(
  target: string,
  parents: Array<string> = [head.epoch],
): Promise<SignedEvent<EpochEvent>> {
  return await createRevoke({
    did,
    head,
    parents,
    signer: {
      member: { authorityPrivateKey: memberAuthorityPrivateKey(member.key), add: member.add },
    },
    target,
  })
}

const template = await createRevoke({
  did,
  head,
  parents: [head.epoch],
  signer: { root: { seed, profile } },
  target: 'did:key:zForged',
})

function forged(i: number): SignedEvent<EpochEvent> {
  return { event: { ...template.event, x: `did:key:zForgedOther${i}` }, sigs: template.sigs }
}

function shuffled<TValue>(items: Array<TValue>, salt: number): Array<TValue> {
  return items
    .map((item, i) => ({ item, rank: digestOf(`${salt}:${i}`) }))
    .sort((x, y) => (x.rank < y.rank ? -1 : 1))
    .map(({ item }) => item)
}

const honest = [await revoke('did:key:zOne'), await revoke('did:key:zTwo')]

beforeEach(() => {
  checks.count = 0
})

describe('the failed-signature budget', () => {
  test('a presentation whose forgeries exceed the budget is refused, whatever its order', async () => {
    const forgeries = Array.from({ length: MAX_FAILED_SIGNATURES + 1 }, (_, i) => forged(i))
    for (const salt of [1, 2, 3, 4]) {
      const events = shuffled([...honest, ...forgeries], salt)
      expect(await foldLog({ did, input: { chain, events } })).toEqual({
        ok: false,
        reason: TOO_MANY_FAILED_SIGNATURES,
        index: -1,
      })
    }
  }, 15_000)

  test('the refusal stops checking once the budget is spent', async () => {
    const forgeries = Array.from({ length: 4 * MAX_FAILED_SIGNATURES }, (_, i) => forged(i))
    expect((await foldLog({ did, input: { chain, events: forgeries } })).ok).toBe(false)
    expect(checks.count).toBe(MAX_FAILED_SIGNATURES + 1)
  })

  test('forgeries up to the budget still fold, each refused', async () => {
    const forgeries = Array.from({ length: MAX_FAILED_SIGNATURES }, (_, i) => forged(i))
    const result = await foldLog({
      did,
      input: { chain, events: shuffled([...honest, ...forgeries], 7) },
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.applied).toHaveLength(honest.length)
    expect(result.rejected).toBe(MAX_FAILED_SIGNATURES)
  })

  test('a copy is charged once per distinct signature list, and per signature it carries', async () => {
    const [one] = honest as [SignedEvent<EpochEvent>]
    const bad = (i: number) => ({ event: one.event, sigs: [`!${String(i).padStart(4, '0')}`] })
    const distinct = Array.from({ length: MAX_FAILED_SIGNATURES + 1 }, (_, i) => bad(i))
    expect((await foldLog({ did, input: { chain, events: [one, ...distinct] } })).ok).toBe(false)
    const repeated = Array.from({ length: 4 * MAX_FAILED_SIGNATURES }, () => bad(0))
    expect((await foldLog({ did, input: { chain, events: [one, ...repeated] } })).ok).toBe(true)
    const wide = (i: number) => ({ ...forged(i), sigs: Array.from({ length: 16 }, () => 'AAAA') })
    const few = Array.from({ length: MAX_FAILED_SIGNATURES / 16 }, (_, i) => wide(i))
    expect((await foldLog({ did, input: { chain, events: few } })).ok).toBe(true)
    expect((await foldLog({ did, input: { chain, events: [...few, forged(999)] } })).ok).toBe(false)
  })
})

describe('held memory', async () => {
  const stored = (
    await authoritativeLog({
      did,
      loaded: { chain, events: honest },
      seen: undefined,
      context: 'test',
    })
  ).log

  test('a refused presentation leaves memory as it was', async () => {
    const store = createMemoryLogStore()
    const loaded: { log: ControllerLog } = { log: { chain, events: honest } }
    const resolver = createControllerResolver({
      loadLog: async () => loaded.log,
      history: store,
    })
    await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
    })
    const before = await store.get(did)
    const forgeries = Array.from({ length: MAX_FAILED_SIGNATURES + 1 }, (_, i) => forged(i))
    loaded.log = { chain, events: [await revoke('did:key:zThree'), ...forgeries] }
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(head.keys[0] as string) },
      }),
    ).rejects.toThrow(TOO_MANY_FAILED_SIGNATURES)
    expect(await store.get(did)).toBe(before)
  })

  test('held events are folded without checking their signatures again', async () => {
    checks.count = 0
    const nothingNew = await authoritativeLog({
      did,
      loaded: { chain, events: [] },
      seen: stored,
      context: 'test',
    })
    expect(nothingNew.result.applied).toHaveLength(honest.length)
    expect(checks.count).toBe(0)

    await authoritativeLog({
      did,
      loaded: { chain, events: honest },
      seen: stored,
      context: 'test',
    })
    expect(checks.count).toBe(0)

    const fresh = await revoke('did:key:zThree')
    const grown = await authoritativeLog({
      did,
      loaded: { chain, events: [fresh] },
      seen: stored,
      context: 'test',
    })
    expect(checks.count).toBe(1)
    expect(grown.result.applied).toContain(digestOf(fresh.event))
  })

  test('forged copies of a held event are not charged', async () => {
    const [one] = honest as [SignedEvent<EpochEvent>]
    const copies = Array.from({ length: 2 * MAX_FAILED_SIGNATURES }, (_, i) => {
      return {
        event: one.event,
        sigs: [`A${i}`],
      }
    })
    const result = await authoritativeLog({
      did,
      loaded: { chain, events: copies },
      seen: stored,
      context: 'test',
    })
    expect(checks.count).toBe(0)
    expect(result.log.events).toEqual(stored.events)
  })

  test('a held event the stored chain no longer anchors is not trusted', async () => {
    const settled = await createRotate({
      seed,
      profile,
      did,
      prior: rot.event,
      state: head,
      snapshot: { members: [member], deny: [] },
    })
    const result = await authoritativeLog({
      did,
      loaded: { chain: [...chain, settled], events: [] },
      seen: stored,
      context: 'test',
    })
    expect(result.result.applied).toEqual([])
    expect(result.log.events).toEqual([])
  })

  test('nothing new answers with the stored log itself, so a store can skip the write', async () => {
    const same = await authoritativeLog({
      did,
      loaded: { chain, events: [...honest].reverse() },
      seen: stored,
      context: 'test',
    })
    expect(same.log).toBe(stored)
    const reread = JSON.parse(JSON.stringify(stored)) as ControllerLog
    expect(
      (
        await authoritativeLog({
          did,
          loaded: { chain, events: [] },
          seen: reread,
          context: 'test',
        })
      ).log,
    ).toBe(reread)
    const grown = await authoritativeLog({
      did,
      loaded: { chain, events: [await revoke('did:key:zThree')] },
      seen: stored,
      context: 'test',
    })
    expect(grown.log).not.toBe(stored)
  })

  test('the memory store skips the write when the update returns the current log', async () => {
    const store = createMemoryLogStore()
    const first = await store.merge({ did, update: async () => stored })
    const again = await store.merge({ did, update: async (current) => current ?? stored })
    expect(again).toBe(first)
    expect(await store.get(did)).toBe(first)
  })
})
