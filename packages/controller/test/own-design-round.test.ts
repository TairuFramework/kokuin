import { encodePublicKey, stringifyToken, verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import type { EventCommon } from '../src/events.js'
import {
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
  type MemberEntry,
  type SignedEvent,
} from '../src/events.js'
import { foldLog, MAX_SKIPPED_SLACK, snapshotOf, TOO_MANY_UNKNOWN_EVENTS } from '../src/fold.js'
import { createMemoryLogStore, LOG_NOT_AUTHORITATIVE } from '../src/history.js'
import { createControllerIdentityWithKey } from '../src/identity.js'
import { createControllerResolver } from '../src/resolver.js'
import { resolveBranches } from '../src/supersede.js'
import { chainHead } from './chain-head.js'
import { memberDID } from './member-fixture.js'

type SettleParams = {
  did: string
  prior: EventCommon
  deny: Array<string>
}

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(11)

async function denySet(
  resolver: { resolveDenySet?: (did: string) => Promise<ReadonlySet<string>> },
  did: string,
): Promise<ReadonlySet<string>> {
  if (resolver.resolveDenySet == null) {
    throw new Error('resolver publishes no deny set')
  }
  return await resolver.resolveDenySet(did)
}

async function build() {
  const inception = await createInception({ seed, profile: 0 })
  return { inception, did: didFromInception(inception.event) }
}

async function settle({ did, prior, deny }: SettleParams): Promise<SignedEvent> {
  return await createRotate({ seed, profile: 0, did, prior, snapshot: { members: [], deny } })
}

function padding(did: string, prior: SignedEvent, index: number): SignedEvent {
  return {
    event: {
      v: 1,
      t: `pad-${index}` as never,
      i: did,
      g: prior.event.g,
      s: prior.event.s + 1,
      p: digestOf(prior.event),
      crit: false,
    },
    sigs: [],
  }
}

describe('a keyless peer cannot switch duplicity detection off', () => {
  test('a forged unsigned branch is filtered, not fatal', async () => {
    const { inception, did } = await build()
    const honest = [
      [inception, await settle({ did, prior: inception.event, deny: ['did:key:zA'] })],
      [inception, await settle({ did, prior: inception.event, deny: ['did:key:zB'] })],
    ]

    const control = await resolveBranches({ did, chains: honest })
    expect(control.ok).toBe(false)
    if (control.ok) return
    expect(control.failure).toBe('duplicity')

    const forged: SignedEvent = {
      event: {
        v: 1,
        t: 'rev',
        i: did,
        g: 0,
        s: 1,
        p: digestOf(inception.event),
        crit: true,
        x: 'did:key:zC',
      } as never,
      sigs: [],
    }
    const attacked = await resolveBranches({ did, chains: [...honest, [inception, forged]] })
    expect(attacked.ok).toBe(false)
    if (attacked.ok) return
    expect(attacked.failure, 'the fork is still reported').toBe('duplicity')
    expect(attacked.duplicity).toEqual(control.duplicity)
  })

  test('the forged branch cannot become the winner', async () => {
    const { inception, did } = await build()
    const honest = [
      inception,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        snapshot: { members: [], deny: [] },
      }),
    ]
    const forged: SignedEvent = {
      event: {
        v: 1,
        t: 'rev',
        i: did,
        g: 0,
        s: 1,
        p: digestOf(inception.event),
        crit: true,
        x: 'did:key:zC',
      } as never,
      sigs: [],
    }
    const result = await resolveBranches({ did, chains: [honest, [inception, forged]] })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.winner).toBe(honest)
  })
})

describe('unsigned padding cannot grow a log without limit', () => {
  test('a padded log is refused, and the same log within budget is not', async () => {
    const { inception, did } = await build()

    const within = [
      inception,
      ...Array.from({ length: MAX_SKIPPED_SLACK }, (_, i) => padding(did, inception, i)),
    ]
    const controlResult = await foldLog({ did, input: { chain: within, events: [] } })
    expect(controlResult.ok, 'padding within the slack still folds').toBe(true)

    const beyond = [
      inception,
      ...Array.from({ length: MAX_SKIPPED_SLACK + 2 }, (_, i) => padding(did, inception, i)),
    ]
    const attacked = await foldLog({ did, input: { chain: beyond, events: [] } })
    expect(attacked.ok).toBe(false)
    if (attacked.ok) return
    expect(attacked.reason).toBe(TOO_MANY_UNKNOWN_EVENTS)
  })

  test('the budget grows with the log’s own real length', async () => {
    const { inception, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const log = [
      inception,
      rot,
      ...Array.from({ length: MAX_SKIPPED_SLACK + 1 }, (_, i) => padding(did, rot, i)),
    ]
    expect((await foldLog({ did, input: { chain: log, events: [] } })).ok).toBe(true)
  })
})

describe('carrying a state forward cannot silently drop the rest of it', () => {
  test('snapshotOf keeps what a hand-written snapshot loses', async () => {
    const { inception, did } = await build()
    const peer = 'did:key:zPeer'
    const memberKey = encodePublicKey({
      publicKey: deriveKeyPair({
        seed: new Uint8Array(32).fill(12),
        path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
        alg: 'EdDSA',
      }).publicKey,
      alg: 'EdDSA',
    })
    const member: MemberEntry = {
      did: memberDID(memberKey),
      key: memberKey,
      add: digestOf('the add that admitted it'),
      lease: 1_900_000_000,
    }
    const leaked = keyTarget(at(inception.event.k, 0))
    const settled = await createRotate({
      seed,
      profile: 0,
      state: await chainHead(did, [inception]),
      did,
      prior: inception.event,
      snapshot: { deny: [peer, leaked], members: [member] },
    })
    const folded = await foldLog({ did, input: { chain: [inception, settled], events: [] } })
    expect(folded.ok).toBe(true)
    if (!folded.ok) return
    const state = at(folded.states, 1)
    expect([...state.deny].sort()).toEqual([peer, leaked].sort())

    const byHand = await settle({ did, prior: settled.event, deny: [leaked] })
    const lost = await foldLog({
      did,
      input: { chain: [inception, settled, byHand], events: [] },
    })
    expect(lost.ok).toBe(true)
    if (!lost.ok) return
    expect(at(lost.states, 2).members.size, 'the member is no longer in the set').toBe(0)
    const forgotten = await settle({ did, prior: settled.event, deny: [peer] })
    expect(
      await foldLog({ did, input: { chain: [inception, settled, forgotten], events: [] } }),
    ).toMatchObject({
      ok: false,
      reason: 'snapshot drops a retired key denial',
    })

    const pruned = await createRotate({
      seed,
      profile: 0,
      did,
      prior: settled.event,
      state,
      snapshot: snapshotOf({ state, deny: [peer] }),
    })
    const kept = await foldLog({
      did,
      input: { chain: [inception, settled, pruned], events: [] },
    })
    expect(kept.ok).toBe(true)
    if (!kept.ok) return
    expect(at(kept.states, 2).deny.has(leaked)).toBe(true)
    expect(at(kept.states, 2).deny.has(peer)).toBe(false)
    expect(at(kept.states, 2).members.get(member.add)).toEqual({
      ...member,
      removed: false,
      effective: true,
    })
  })
})

describe('signing as the profile without the root seed', () => {
  test('the current authority key alone produces a verifiable token', async () => {
    const { inception, did } = await build()
    const log = [
      inception,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        snapshot: { members: [], deny: [] },
      }),
    ]
    const current = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'ML-DSA-65-Ed25519',
    })

    const identity = await createControllerIdentityWithKey({
      privateKey: current.privateKey,
      log: { chain: log, events: [] },
    })
    expect(identity.id).toBe(did)
    const token = stringifyToken(await identity.signToken({ payload: { hello: 'world' } }))
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })
    const verified = await verifyToken({ keyPurpose: 'authority', token, methods: [resolver] })
    expect(verified.payload.iss).toBe(did)

    const retired = deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    })
    await expect(async () => {
      return await createControllerIdentityWithKey({
        privateKey: retired.privateKey,
        log: { chain: log, events: [] },
      })
    }).rejects.toThrow(/not one of the current authority keys/)
  })
})

describe('a truncated log is refused when one further along has been seen', () => {
  async function resolverOver(logs: Array<Array<SignedEvent>>) {
    let call = 0
    return createControllerResolver({
      history: createMemoryLogStore(),
      loadLog: async () => {
        const chain = logs[Math.min(call++, logs.length - 1)]
        return chain === undefined ? undefined : { chain, events: [] }
      },
    })
  }

  test('a prefix served after the full log is refused', async () => {
    const { inception, did } = await build()
    const peer = 'did:key:zThief'
    const full = [inception, await settle({ did, prior: inception.event, deny: [peer] })]
    const truncated = [inception]

    const resolver = await resolverOver([full, truncated])
    expect([...(await denySet(resolver, did))].includes(peer)).toBe(true)
    await expect(resolver.resolveDenySet?.(did)).rejects.toThrow(LOG_NOT_AUTHORITATIVE)
  })

  test('CONTROL — the same log served again is not a truncation', async () => {
    const { inception, did } = await build()
    const full = [
      inception,
      await settle({ did, prior: inception.event, deny: ['did:key:zThief'] }),
    ]
    const resolver = await resolverOver([full, [...full]])
    await resolver.resolveDenySet?.(did)
    expect([...(await denySet(resolver, did))]).toEqual(['did:key:zThief'])
  })

  test('CONTROL — a log carried further is accepted', async () => {
    const { inception, did } = await build()
    const first = [inception]
    const later = [
      inception,
      await settle({ did, prior: inception.event, deny: ['did:key:zThief'] }),
    ]
    const resolver = await resolverOver([first, later])
    await resolver.resolveDenySet?.(did)
    expect([...(await denySet(resolver, did))]).toEqual(['did:key:zThief'])
  })
})
