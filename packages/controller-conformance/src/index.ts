export type CreateRotateParams = {
  seed: Uint8Array
  profile: number
  did: string
  state?: ConformanceKeyState
  prior: ConformanceEvent
  snapshot: ConformanceStateSnapshot
}
export type CreateResetParams = {
  seed: Uint8Array
  profile: number
  gen: number
  snapshot?: ConformanceStateSnapshot
}
export type AuthorityPrivateKeyParams = {
  seed: Uint8Array
  profile: number
  gen: number
  seq: number
}
type RotateParams = {
  seed: Uint8Array
  did: string
  state?: ConformanceKeyState
  prior: ConformanceEvent
  snapshot?: ConformanceStateSnapshot
}
type RevokeParams = {
  signer: ConformanceEpochSigner
  target: string
  parents?: Array<string>
  on?: ConformanceKeyState
}

export type ConformanceEvent = {
  v: 1
  t: string
  i?: string
  g: number
  s: number
  p?: string
  crit: boolean
  [key: string]: unknown
}

export type ConformanceSigned = {
  event: ConformanceEvent
  sigs: Array<string>
  recoveryKey?: string
}

export type ConformanceMemberEntry = { did: string; key: string; add: string; lease: number }

export type ConformanceStateSnapshot = {
  members: Array<ConformanceMemberEntry>
  deny: Array<string>
}

export type ConformanceKeyState = {
  gen: number
  seq: number
  keyGen: number
  keySeq: number
  keys: Array<string>
  agreement: Array<string>
  next: Array<string>
  recovery: string
  deny: ReadonlySet<string>
  documents: ReadonlyMap<string, string>
  members: ReadonlyMap<string, ConformanceMemberEntry & { removed: boolean; effective: boolean }>
  epoch: string
  saturated: boolean
  digest: string
}

export type ConformanceLog = {
  chain: Array<ConformanceSigned>
  events: Array<ConformanceEpochSigned>
}

export type ConformanceFoldResult =
  | {
      ok: true
      states: Array<ConformanceKeyState>
      head: ConformanceKeyState
      applied: Array<string>
      pending: number
      rejected: number
    }
  | { ok: false; reason: string; index: number }

export type ConformanceDuplicity = {
  gen: number
  seq: number
  digests: [string, string]
}

export type ConformanceResolveFailure = 'duplicity' | 'no-valid-branch'

export type ConformanceResolveResult =
  | { ok: true; winner: Array<ConformanceSigned>; superseded: number }
  | { ok: false; failure: ConformanceResolveFailure; duplicity: ConformanceDuplicity }

export type ConformanceProfileEntry = {
  index: number
  did: string
  handle: string
}

export type ConformanceEpochSigned = { event: Record<string, unknown>; sigs: Array<string> }

export type ConformanceEpochSigner =
  | { root: { seed: Uint8Array; profile: number } }
  | { member: { privateKey: Uint8Array; add: string } }

export type ConformanceEpochBody =
  | { t: 'add'; member: { did: string; key: string; lease: number } }
  | { t: 'ren'; add: string; lease: number }
  | { t: 'rmv'; add: string }
  | { t: 'rev'; target: string }

export type ConformanceEpochEventParams = {
  signer: ConformanceEpochSigner
  did: string
  head: ConformanceKeyState
  parents: Array<string>
  body: ConformanceEpochBody
}

export type ControllerImplementation = {
  name: string
  createInception: (
    params: ControllerImplementationCreateInceptionParams,
  ) => Promise<ConformanceSigned>
  createRotate: (params: CreateRotateParams) => Promise<ConformanceSigned>
  createReset: (params: CreateResetParams) => Promise<ConformanceSigned>
  didFromInception: (event: ConformanceEvent) => string
  foldLog: (params: ControllerImplementationFoldLogParams) => Promise<ConformanceFoldResult>
  resolveBranches: (
    params: ControllerImplementationResolveBranchesParams,
  ) => Promise<ConformanceResolveResult>
  enumerateProfiles: (
    params: ControllerImplementationEnumerateProfilesParams,
  ) => Array<ConformanceProfileEntry>
  digestOf: (value: unknown) => string
  recoveryPrivateKey: (params: ControllerImplementationRecoveryPrivateKeyParams) => Uint8Array
  authorityPrivateKey: (params: AuthorityPrivateKeyParams) => Uint8Array
  createEpochEvent: (params: ConformanceEpochEventParams) => Promise<ConformanceEpochSigned>
  memberKeyPair: () => { privateKey: Uint8Array; key: string; did: string }
  memberPeerDID: (key: string) => string
  signEvent: (params: ControllerImplementationSignEventParams) => Promise<Array<string>>
}

export type ConformanceExpectation = {
  toBe: (expected: unknown) => void
  toEqual: (expected: unknown) => void
  toBeUndefined: () => void
  toHaveLength: (expected: number) => void
  not: ConformanceExpectation
}

export type ConformanceSuite = {
  describe: (name: string, fn: () => void) => void
  test: (name: string, fn: () => void | Promise<void>) => void
  expect: (value: unknown) => ConformanceExpectation
}

function at<TValue>(items: ReadonlyArray<TValue>, index: number): TValue {
  const item = items[index]
  if (item === undefined) {
    throw new Error(`expected an element at index ${index}`)
  }
  return item
}

function once<TValue>(create: () => Promise<TValue>): () => Promise<TValue> {
  let created: Promise<TValue> | undefined
  return () => {
    created ??= create()
    return created
  }
}

function permutations<TValue>(items: Array<TValue>): Array<Array<TValue>> {
  if (items.length <= 1) {
    return [items]
  }
  return items.flatMap((item, i) => {
    return permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => {
      return [item, ...rest]
    })
  })
}

export type RunControllerConformanceParams = {
  suite: ConformanceSuite
  impl: ControllerImplementation
}

export function runControllerConformance({ impl, suite }: RunControllerConformanceParams): void {
  const keyTarget = (key: string): string => `#${impl.digestOf(key)}`
  const { describe, test, expect } = suite

  const seedA = new Uint8Array(32).fill(1)
  const seedB = new Uint8Array(32).fill(2)
  const seedC = new Uint8Array(32).fill(9)

  const peerA = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
  const peerB = 'did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG'
  const peerC = 'did:key:z6MkfriQZgZXhtFA6kFHzuvhLHGRDDNzGRxeLnpKmZzHwUXR'

  function memberOf(did: string, add: string): ConformanceMemberEntry {
    const key = did.slice('did:key:'.length)
    return { did: impl.memberPeerDID(key), key, add, lease: 1_900_000_000 }
  }

  async function initialState(did: string, icp: ConformanceSigned) {
    const result = await impl.foldLog({ did, input: { chain: [icp], events: [] } })
    if (!result.ok) throw new Error(result.reason)
    return result.head
  }
  async function rotate({
    seed,
    did,
    prior,
    state,
    snapshot = { members: [], deny: [] },
  }: RotateParams): Promise<ConformanceSigned> {
    return await impl.createRotate({
      seed,
      profile: 0,
      did,
      prior,
      state,
      snapshot,
    })
  }

  async function denying(
    did: string,
    prior: ConformanceEvent,
    deny: Array<string>,
  ): Promise<ConformanceSigned> {
    return await rotate({ seed: seedA, did, prior, snapshot: { members: [], deny } })
  }

  describe(`${impl.name} controller conformance`, () => {
    describe('determinism', () => {
      test('same seed and profile index reproduce byte-identical inception', async () => {
        expect(await impl.createInception({ seed: seedA, profile: 0 })).toEqual(
          await impl.createInception({ seed: seedA, profile: 0 }),
        )
      })

      test('same seed and profile index reproduce the same DID', async () => {
        const first = impl.didFromInception(
          (await impl.createInception({ seed: seedA, profile: 0 })).event,
        )
        const second = impl.didFromInception(
          (await impl.createInception({ seed: seedA, profile: 0 })).event,
        )
        expect(first).toBe(second)
      })

      test('a different seed produces a different DID', async () => {
        const didA = impl.didFromInception(
          (await impl.createInception({ seed: seedA, profile: 0 })).event,
        )
        const didB = impl.didFromInception(
          (await impl.createInception({ seed: seedB, profile: 0 })).event,
        )
        expect(didA).not.toBe(didB)
      })

      test('a different profile index produces a different DID for the same seed', async () => {
        const did0 = impl.didFromInception(
          (await impl.createInception({ seed: seedA, profile: 0 })).event,
        )
        const did1 = impl.didFromInception(
          (await impl.createInception({ seed: seedA, profile: 1 })).event,
        )
        expect(did0).not.toBe(did1)
      })
    })

    describe('no ambient state', () => {
      test('an inception carries exactly the protocol fields', async () => {
        const { event } = await impl.createInception({ seed: seedA, profile: 0 })
        const keys = Object.keys(event).sort()
        expect(keys).toEqual(['crit', 'g', 'k', 'ka', 'kt', 'n', 'nt', 'r', 's', 't', 'v'])
      })

      test('the DID is absent from the inception body — it is the hash of the event', async () => {
        expect((await impl.createInception({ seed: seedA, profile: 0 })).event.i).toBeUndefined()
      })
    })

    describe('pre-rotation', () => {
      test('a rotate signed by the pre-committed next keys folds successfully', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const result = await impl.foldLog({ did, input: { chain: [icp, rot], events: [] } })
        expect(result.ok).toBe(true)
      })

      test('a rotate not signed by the pre-committed keys is rejected', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const other = await impl.createInception({ seed: seedC, profile: 0 })
        const template = await rotate({
          seed: seedC,
          did: impl.didFromInception(other.event),
          prior: other.event,
        })
        const event = { ...template.event, i: did, p: impl.digestOf(icp.event) }
        const forged = {
          event,
          sigs: await impl.signEvent({
            event,
            privateKeys: [impl.authorityPrivateKey({ seed: seedC, profile: 0, gen: 0, seq: 1 })],
          }),
        }
        const result = await impl.foldLog({ did, input: { chain: [icp, forged], events: [] } })
        expect(result.ok).toBe(false)
      })
    })

    describe('root override', () => {
      test('a reset signed by the committed recovery key folds successfully', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const reset = await impl.createReset({ seed: seedA, profile: 0, gen: 1 })
        const result = await impl.foldLog({ did, input: { chain: [icp, reset], events: [] } })
        expect(result.ok).toBe(true)
      })

      test('a reset with a genuinely valid signature from an uncommitted recovery key is rejected', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const legitimate = await impl.createReset({ seed: seedA, profile: 0, gen: 1 })
        const thiefReset = await impl.createReset({ seed: seedC, profile: 0, gen: 1 })
        const thiefRecoveryPrivateKey = impl.recoveryPrivateKey({ seed: seedC, profile: 0 })
        const forged: ConformanceSigned = {
          event: legitimate.event,
          sigs: await impl.signEvent({
            event: legitimate.event,
            privateKeys: [thiefRecoveryPrivateKey],
          }),
          recoveryKey: thiefReset.recoveryKey,
        }
        const result = await impl.foldLog({ did, input: { chain: [icp, forged], events: [] } })
        expect(result.ok).toBe(false)
      })
    })

    describe('position-dependence', () => {
      test('a peer denied at sequence N is not denied at N-1', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const denied = await denying(did, rot.event, [peerA])
        const result = await impl.foldLog({
          did,
          input: { chain: [icp, rot, denied], events: [] },
        })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(at(result.states, 1).deny.has(peerA)).toBe(false)
        expect(at(result.states, 2).deny.has(peerA)).toBe(true)
      })
    })

    describe('state snapshots', () => {
      test('the state after a rotate is its snapshot', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const member = memberOf(peerB, impl.digestOf('the add that admitted it'))
        const first = await rotate({
          seed: seedA,
          did,
          prior: icp.event,
          state: await initialState(did, icp),
          snapshot: { members: [member], deny: [peerA] },
        })
        const second = await rotate({ seed: seedA, did, prior: first.event })
        const result = await impl.foldLog({
          did,
          input: { chain: [icp, first, second], events: [] },
        })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect([...at(result.states, 1).deny]).toEqual([peerA])
        expect(at(result.states, 1).members.get(member.add)).toEqual({
          ...member,
          removed: false,
          effective: true,
        })
        expect(at(result.states, 2).deny.size).toBe(0)
        expect(at(result.states, 2).members.size).toBe(0)
        expect(at(result.states, 1).epoch).toBe(at(result.states, 1).digest)
        expect(at(result.states, 1).saturated).toBe(false)
      })

      test('a rotate carrying no snapshot does not fold', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const valid = await rotate({ seed: seedA, did, prior: icp.event })
        const { m: _m, d: _d, ...bare } = valid.event
        const revealed = impl.authorityPrivateKey({ seed: seedA, profile: 0, gen: 0, seq: 1 })
        const resign = async (event: ConformanceEvent): Promise<ConformanceSigned> => {
          return {
            event,
            sigs: await impl.signEvent({ event, privateKeys: [revealed] }),
          }
        }
        expect(
          (
            await impl.foldLog({
              did,
              input: { chain: [icp, await resign({ ...valid.event })], events: [] },
            })
          ).ok,
        ).toBe(true)
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, await resign(bare as ConformanceEvent)],
                events: [],
              },
            })
          ).ok,
        ).toBe(false)
      })

      test('a snapshot member may not pin a root key', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rootKey = at(icp.event.k as Array<string>, 0)
        const root = memberOf(`did:key:${rootKey}`, impl.digestOf('root as a member'))
        const other = memberOf(peerB, impl.digestOf('root as a member'))
        const refused = await rotate({
          seed: seedA,
          did,
          prior: icp.event,
          state: await initialState(did, icp),
          snapshot: { members: [{ ...root, did: other.did }], deny: [] },
        })
        expect((await impl.foldLog({ did, input: { chain: [icp, refused], events: [] } })).ok).toBe(
          false,
        )
        const control = await rotate({
          seed: seedA,
          did,
          prior: icp.event,
          state: await initialState(did, icp),
          snapshot: { members: [other], deny: [] },
        })
        expect((await impl.foldLog({ did, input: { chain: [icp, control], events: [] } })).ok).toBe(
          true,
        )
      })
    })

    describe('key denial', () => {
      test('a `#<key>` entry lands in the deny set under that spelling', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const retired = keyTarget(at(icp.event.k as Array<string>, 0))
        const denied = await denying(did, rot.event, [retired])
        const result = await impl.foldLog({
          did,
          input: { chain: [icp, rot, denied], events: [] },
        })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(at(result.states, 1).deny.has(retired)).toBe(false)
        expect(at(result.states, 2).deny.has(retired)).toBe(true)
      })

      test('a rotate cannot establish a key its own snapshot denies', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const own = keyTarget(
          at((await rotate({ seed: seedA, did, prior: icp.event })).event.k as Array<string>, 0),
        )
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, await denying(did, icp.event, [own])],
                events: [],
              },
            })
          ).ok,
        ).toBe(false)
        const retired = keyTarget(at(icp.event.k as Array<string>, 0))
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, await denying(did, icp.event, [retired])],
                events: [],
              },
            })
          ).ok,
        ).toBe(true)
      })

      test('a later rotate may not drop a checkpointed retired key', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const retired = keyTarget(at(icp.event.k as Array<string>, 0))
        const first = await denying(did, icp.event, [retired])
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, first, await denying(did, first.event, [])],
                events: [],
              },
            })
          ).ok,
        ).toBe(false)
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, first, await denying(did, first.event, [retired])],
                events: [],
              },
            })
          ).ok,
        ).toBe(true)
        const holder = await denying(did, icp.event, [peerA])
        expect(
          (
            await impl.foldLog({
              did,
              input: {
                chain: [icp, holder, await denying(did, holder.event, [])],
                events: [],
              },
            })
          ).ok,
        ).toBe(true)
      })
    })

    describe('reset', () => {
      test('clears the deny set and increments the generation', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const denied = await denying(did, rot.event, [peerA])
        const reset = await impl.createReset({ seed: seedA, profile: 0, gen: 1 })
        const result = await impl.foldLog({
          did,
          input: { chain: [icp, rot, denied, reset], events: [] },
        })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        const state = at(result.states, 3)
        expect(state.gen).toBe(1)
        expect(state.seq).toBe(0)
        expect(state.deny.has(peerA)).toBe(false)
      })

      test('a blind reset is byte-identical per seed, profile and generation', async () => {
        expect(await impl.createReset({ seed: seedA, profile: 0, gen: 1 })).toEqual(
          await impl.createReset({ seed: seedA, profile: 0, gen: 1 }),
        )
        expect(await impl.createReset({ seed: seedA, profile: 0, gen: 1 })).not.toEqual(
          await impl.createReset({ seed: seedA, profile: 0, gen: 2 }),
        )
      })

      test('a reset with a snapshot folds to that snapshot', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const member = memberOf(peerB, impl.digestOf('carried across the reset'))
        const reset = await impl.createReset({
          seed: seedA,
          profile: 0,
          gen: 1,
          snapshot: { members: [member], deny: [peerA] },
        })
        const result = await impl.foldLog({ did, input: { chain: [icp, reset], events: [] } })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(at(result.states, 1).gen).toBe(1)
        expect([...at(result.states, 1).deny]).toEqual([peerA])
        expect(at(result.states, 1).members.get(member.add)?.effective).toBe(true)
      })
    })

    describe('precedence', () => {
      test('a higher sequence at the same generation wins', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const result = await impl.resolveBranches({ did, chains: [[icp], [icp, rot]] })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(result.winner).toHaveLength(2)
      })

      test('a longer branch does not outrank a rotate it contradicts', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const first = await denying(did, icp.event, [peerA])
        const longer = [icp, first, await denying(did, first.event, [peerB])]
        const shorter = [icp, await denying(did, icp.event, [peerC])]
        for (const order of [
          [longer, shorter],
          [shorter, longer],
        ]) {
          const result = await impl.resolveBranches({ did, chains: order })
          expect(result.ok).toBe(false)
          if (result.ok) {
            continue
          }
          expect(result.duplicity.seq).toBe(1)
        }
      })

      test('a three-way fork reports the same duplicity regardless of presentation order', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const branchA = [icp, await denying(did, icp.event, [peerA])]
        const branchB = [icp, await denying(did, icp.event, [peerB])]
        const branchC = [icp, await denying(did, icp.event, [peerC])]
        const first = await impl.resolveBranches({
          did,
          chains: [branchA, branchB, branchC],
        })
        expect(first.ok).toBe(false)
        for (const order of [
          [branchA, branchC, branchB],
          [branchC, branchA, branchB],
        ]) {
          expect(await impl.resolveBranches({ did, chains: order })).toEqual(first)
        }
      })

      test('a reset re-parented onto a different prefix is one history, not a fork', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        for (const reset of [
          await impl.createReset({ seed: seedA, profile: 0, gen: 1 }),
          await impl.createReset({
            seed: seedA,
            profile: 0,
            gen: 1,
            snapshot: { members: [], deny: [peerA] },
          }),
        ]) {
          const appended = [icp, await rotate({ seed: seedA, did, prior: icp.event }), reset]
          const carried = [icp, reset, await rotate({ seed: seedA, did, prior: reset.event })]
          for (const order of [
            [appended, carried],
            [carried, appended],
          ]) {
            const result = await impl.resolveBranches({ did, chains: order })
            expect(result.ok).toBe(true)
            if (!result.ok) {
              continue
            }
            expect(result.winner).toEqual(carried)
          }
          const rival = [...appended, await denying(did, reset.event, [peerB])]
          const forked = await impl.resolveBranches({ did, chains: [rival, carried] })
          expect(forked.ok).toBe(false)
          if (!forked.ok) {
            expect([forked.duplicity.gen, forked.duplicity.seq]).toEqual([1, 1])
          }
        }
      })

      test('a current-key root event has no effect once a cold rotate closes its epoch', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const atInception = await impl.foldLog({ did, input: { chain: [icp], events: [] } })
        if (!atInception.ok) {
          throw new Error('inception does not fold')
        }
        const hot = await impl.createEpochEvent({
          signer: { root: { seed: seedA, profile: 0 } },
          did,
          head: atInception.head,
          parents: [atInception.head.epoch],
          body: { t: 'rev', target: peerA },
        })
        const before = await impl.foldLog({ did, input: { chain: [icp], events: [hot] } })
        expect(before.ok && before.head.deny.has(peerA)).toBe(true)

        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        for (const order of [
          [[icp], [icp, rot]],
          [[icp, rot], [icp]],
        ]) {
          const resolved = await impl.resolveBranches({ did, chains: order })
          expect(resolved.ok).toBe(true)
          if (!resolved.ok) {
            continue
          }
          expect(resolved.winner).toEqual([icp, rot])
          const after = await impl.foldLog({
            did,
            input: { chain: resolved.winner, events: [hot] },
          })
          expect(after.ok).toBe(true)
          if (!after.ok) {
            continue
          }
          expect(after.head.deny.has(peerA)).toBe(false)
          expect(after.applied).toHaveLength(0)
        }
      })
    })

    describe('idempotence', () => {
      test('identical re-derived branches are not duplicity', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const a = await rotate({ seed: seedA, did, prior: icp.event })
        const b = await rotate({ seed: seedA, did, prior: icp.event })
        const result = await impl.resolveBranches({
          did,
          chains: [
            [icp, a],
            [icp, b],
          ],
        })
        expect(result.ok).toBe(true)
      })
    })

    describe('duplicity', () => {
      test('two distinct rotates at one position are surfaced', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const result = await impl.resolveBranches({
          did,
          chains: [
            [icp, await denying(did, icp.event, [peerA])],
            [icp, await denying(did, icp.event, [peerB])],
          ],
        })
        expect(result.ok).toBe(false)
        if (result.ok) {
          return
        }
        expect(result.duplicity.gen).toBe(0)
        expect(result.duplicity.seq).toBe(1)
      })

      test('two differing resets at one generation are duplicity, resolved by a higher one', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const withSnapshot = [
          icp,
          await impl.createReset({
            seed: seedA,
            profile: 0,
            gen: 1,
            snapshot: { members: [], deny: [peerA] },
          }),
        ]
        const blind = [icp, await impl.createReset({ seed: seedA, profile: 0, gen: 1 })]
        const higher = [icp, await impl.createReset({ seed: seedA, profile: 0, gen: 2 })]
        for (const order of [
          [withSnapshot, blind],
          [blind, withSnapshot],
        ]) {
          const result = await impl.resolveBranches({ did, chains: order })
          expect(result.ok).toBe(false)
          if (result.ok) {
            continue
          }
          expect(result.failure).toBe('duplicity')
          expect(result.duplicity.gen).toBe(1)
          expect(result.duplicity.seq).toBe(0)
        }
        for (const order of [
          [withSnapshot, blind, higher],
          [higher, blind, withSnapshot],
          [blind, higher, withSnapshot],
        ]) {
          const result = await impl.resolveBranches({ did, chains: order })
          expect(result.ok).toBe(true)
          if (!result.ok) {
            continue
          }
          expect(result.winner).toEqual(higher)
        }
      })
    })

    describe('criticality', () => {
      test('an unknown critical event fails the fold closed', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const unknown: ConformanceSigned = {
          event: { v: 1, t: 'xyz', i: did, g: 0, s: 1, p: impl.digestOf(icp.event), crit: true },
          sigs: [],
        }
        const result = await impl.foldLog({ did, input: { chain: [icp, unknown], events: [] } })
        expect(result.ok).toBe(false)
      })

      test('an unknown non-critical event is skipped and the fold continues', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const unknown: ConformanceSigned = {
          event: { v: 1, t: 'xyz', i: did, g: 0, s: 1, p: impl.digestOf(icp.event), crit: false },
          sigs: [],
        }
        const result = await impl.foldLog({ did, input: { chain: [icp, unknown], events: [] } })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(result.states).toHaveLength(2)
        expect(at(result.states, 1).seq).toBe(0)
      })

      test('a chain revoke is an unknown critical event', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const revoke: ConformanceSigned = {
          event: {
            v: 1,
            t: 'rev',
            i: did,
            g: 0,
            s: 1,
            p: impl.digestOf(icp.event),
            crit: true,
            x: peerA,
          },
          sigs: [],
        }
        expect((await impl.foldLog({ did, input: { chain: [icp, revoke], events: [] } })).ok).toBe(
          false,
        )
      })

      test('an unknown event with no criticality flag fails closed', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const unknown = {
          event: { v: 1, t: 'xyz', i: did, g: 0, s: 1, p: impl.digestOf(icp.event) },
          sigs: [],
        } as unknown as ConformanceSigned
        const result = await impl.foldLog({ did, input: { chain: [icp, unknown], events: [] } })
        expect(result.ok).toBe(false)
      })

      test('a skipped event claiming a position it does not hold is rejected', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        for (const position of [
          { g: 0, s: Number.MAX_SAFE_INTEGER },
          { g: Number.MAX_SAFE_INTEGER, s: Number.MAX_SAFE_INTEGER },
          { g: 0, s: 0 },
          { g: 0, s: 2 },
          { g: 1, s: 1 },
        ]) {
          const unknown: ConformanceSigned = {
            event: {
              v: 1,
              t: 'xyz',
              i: did,
              ...position,
              p: impl.digestOf(icp.event),
              crit: false,
            },
            sigs: [],
          }
          expect(
            (await impl.foldLog({ did, input: { chain: [icp, unknown], events: [] } })).ok,
          ).toBe(false)
        }
      })
    })

    describe('enumeration', () => {
      test('profiles are a pure function of the seed', () => {
        expect(impl.enumerateProfiles({ seed: seedA, count: 3 })).toEqual(
          impl.enumerateProfiles({ seed: seedA, count: 3 }),
        )
      })

      test('DIDs match the inception-derived identifiers', async () => {
        const first = at(impl.enumerateProfiles({ seed: seedA, count: 1 }), 0)
        expect(first.did).toBe(
          impl.didFromInception((await impl.createInception({ seed: seedA, profile: 0 })).event),
        )
      })

      test('different seeds produce different profiles', () => {
        const fromA = at(impl.enumerateProfiles({ seed: seedA, count: 1 }), 0)
        const fromB = at(impl.enumerateProfiles({ seed: seedB, count: 1 }), 0)
        expect(fromA.did).not.toBe(fromB.did)
      })

      test('handles are stable for the same DID', () => {
        const first = at(impl.enumerateProfiles({ seed: seedA, count: 1 }), 0)
        const again = at(impl.enumerateProfiles({ seed: seedA, count: 1 }), 0)
        expect(first.handle).toBe(again.handle)
      })
    })

    describe('agreement keys', () => {
      test('a folded inception exposes a non-empty agreement set', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const result = await impl.foldLog({ did, input: { chain: [icp], events: [] } })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(at(result.states, 0).agreement.length > 0).toBe(true)
        expect(at(result.states, 0).agreement).toEqual(icp.event.ka)
      })

      test('a rotate replaces the agreement set', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const rot = await rotate({ seed: seedA, did, prior: icp.event })
        const result = await impl.foldLog({ did, input: { chain: [icp, rot], events: [] } })
        expect(result.ok).toBe(true)
        if (!result.ok) {
          return
        }
        expect(at(result.states, 1).agreement).not.toEqual(at(result.states, 0).agreement)
        expect(at(result.states, 1).agreement).toEqual(rot.event.ka)
      })

      test('an inception with a genuinely valid signature but an empty agreement set is rejected', async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const forgedEvent: ConformanceEvent = { ...icp.event, ka: [] }
        const did = impl.didFromInception(forgedEvent)
        const authorityPrivateKey = impl.authorityPrivateKey({
          seed: seedA,
          profile: 0,
          gen: 0,
          seq: 0,
        })
        const forged: ConformanceSigned = {
          event: forgedEvent,
          sigs: await impl.signEvent({ event: forgedEvent, privateKeys: [authorityPrivateKey] }),
        }
        const result = await impl.foldLog({ did, input: { chain: [forged], events: [] } })
        expect(result.ok).toBe(false)
      })
    })

    describe('epoch merge', () => {
      const epochMerge = once(async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const keyA = impl.memberKeyPair()
        const keyB = impl.memberKeyPair()
        const entryA = {
          ...keyA,
          add: impl.digestOf('the add that admitted A'),
          lease: 1_900_000_000,
        }
        const entryB = {
          ...keyB,
          add: impl.digestOf('the add that admitted B'),
          lease: 1_900_000_000,
        }
        const toEntry = ({ did: d, key, add, lease }: ConformanceMemberEntry) => {
          return {
            did: d,
            key,
            add,
            lease,
          }
        }
        const rot = await rotate({
          seed: seedA,
          did,
          prior: icp.event,
          state: await initialState(did, icp),
          snapshot: {
            members: [toEntry(entryA), toEntry(entryB)],
            deny: [],
          },
        })
        const chain = [icp, rot]
        const settled = await impl.foldLog({ did, input: { chain, events: [] } })
        if (!settled.ok) {
          throw new Error(`fixture chain does not fold: ${settled.reason}`)
        }
        const head = settled.head
        const root: ConformanceEpochSigner = { root: { seed: seedA, profile: 0 } }
        const memberA: ConformanceEpochSigner = {
          member: { privateKey: keyA.privateKey, add: entryA.add },
        }
        const memberB: ConformanceEpochSigner = {
          member: { privateKey: keyB.privateKey, add: entryB.add },
        }

        async function revoke({
          signer,
          target,
          parents = [head.epoch],
          on = head,
        }: RevokeParams): Promise<ConformanceEpochSigned> {
          return await impl.createEpochEvent({
            signer,
            did,
            head: on,
            parents,
            body: { t: 'rev', target },
          })
        }

        const revA = await revoke({ signer: memberA, target: 'did:key:zA' })
        const revB = await revoke({ signer: memberB, target: 'did:key:zB' })
        const renew = await impl.createEpochEvent({
          signer: root,
          did,
          head,
          parents: [head.epoch],
          body: { t: 'ren', add: entryA.add, lease: 2_000_000_000 },
        })
        const child = await revoke({
          signer: root,
          target: 'did:key:zC',
          parents: [impl.digestOf(revA.event), impl.digestOf(revB.event)],
        })

        async function summary(events: Array<ConformanceEpochSigned>, presented = chain) {
          const result = await impl.foldLog({ did, input: { chain: presented, events } })
          if (!result.ok) {
            return { ok: false, deny: [], members: [], applied: [], pending: 0, rejected: 0 }
          }
          return {
            ok: true,
            deny: [...result.head.deny].sort(),
            members: [...result.head.members.entries()].sort(([x], [y]) => (x < y ? -1 : 1)),
            applied: result.applied,
            pending: result.pending,
            rejected: result.rejected,
          }
        }

        return { icp, did, head, root, revA, revB, renew, child, revoke, summary }
      })

      test('concurrent member revokes merge, in every presentation order', async () => {
        const { revA, revB, renew, child, summary } = await epochMerge()
        const expected = await summary([revA, revB, renew, child])
        expect(expected.ok).toBe(true)
        expect(expected.deny).toEqual(['did:key:zA', 'did:key:zB', 'did:key:zC'])
        expect(expected.applied).toHaveLength(4)
        expect(expected.pending).toBe(0)
        expect(expected.rejected).toBe(0)
        for (const order of permutations([revA, revB, renew, child])) {
          expect(await summary(order)).toEqual(expected)
        }
      })

      test('an event presented twice applies once', async () => {
        const { revA, revB, summary } = await epochMerge()
        expect(await summary([revA, revA, revB])).toEqual(await summary([revA, revB]))
      })

      test('an event naming an older epoch has no effect', async () => {
        const { icp, did, root, revoke, summary } = await epochMerge()
        const atInception = await impl.foldLog({ did, input: { chain: [icp], events: [] } })
        if (!atInception.ok) {
          throw new Error('inception does not fold')
        }
        const stale = await revoke({
          signer: root,
          target: 'did:key:zOld',
          parents: [atInception.head.epoch],
          on: atInception.head,
        })
        expect(await summary([stale])).toEqual(await summary([]))
      })

      test('an event with a parent from an older epoch is refused', async () => {
        const { icp, head, root, revoke, summary } = await epochMerge()
        const crossing = await revoke({
          signer: root,
          target: 'did:key:zX',
          parents: [head.epoch, impl.digestOf(icp.event)],
        })
        const result = await summary([crossing])
        expect(result).toEqual({ ...(await summary([])), rejected: 1 })
        expect(await summary([await revoke({ signer: root, target: 'did:key:zX' })])).toEqual({
          ...(await summary([])),
          deny: ['did:key:zX'],
          applied: [impl.digestOf((await revoke({ signer: root, target: 'did:key:zX' })).event)],
        })
      })

      test('an event naming a foreign parent beside a genuine one is refused without disturbing it', async () => {
        const { icp, root, revoke, summary } = await epochMerge()
        const parent = await revoke({ signer: root, target: 'did:key:zP' })
        const crossing = await revoke({
          signer: root,
          target: 'did:key:zC',
          parents: [impl.digestOf(parent.event), impl.digestOf(icp.event)],
        })
        const expected = await summary([parent])
        expect(await summary([parent, crossing])).toEqual({ ...expected, rejected: 1 })
        expect(await summary([crossing, parent])).toEqual({ ...expected, rejected: 1 })
      })

      test('an event whose parent is missing waits, and applies once the parent is presented', async () => {
        const { revA, revB, child, summary } = await epochMerge()
        const waiting = await summary([child])
        expect(waiting).toEqual({ ...(await summary([])), pending: 1 })
        const complete = await summary([child, revA, revB])
        expect(complete).toEqual(await summary([revA, revB, child]))
        expect(complete.pending).toBe(0)
        expect(complete.applied).toHaveLength(3)
      })
    })
    describe('management members', () => {
      const digest = (signed: ConformanceEpochSigned) => impl.digestOf(signed.event)

      const managementMembers = once(async () => {
        const icp = await impl.createInception({ seed: seedA, profile: 0 })
        const did = impl.didFromInception(icp.event)
        const keys = [impl.memberKeyPair(), impl.memberKeyPair(), impl.memberKeyPair()]
        const entries = keys.map(({ did: memberDID, key }, i) => {
          return {
            did: memberDID,
            key,
            add: impl.digestOf(`the add that admitted member ${i}`),
            lease: 1_900_000_000,
          }
        })
        const chain = [
          icp,
          await rotate({
            seed: seedA,
            did,
            prior: icp.event,
            state: await initialState(did, icp),
            snapshot: { members: entries, deny: [] },
          }),
        ]
        const settled = await impl.foldLog({ did, input: { chain, events: [] } })
        if (!settled.ok) {
          throw new Error(`fixture chain does not fold: ${settled.reason}`)
        }
        const head = settled.head
        const root: ConformanceEpochSigner = { root: { seed: seedA, profile: 0 } }
        const signers: Array<ConformanceEpochSigner> = keys.map(({ privateKey }, i) => {
          return {
            member: { privateKey, add: at(entries, i).add },
          }
        })
        const [first, second, third] = [at(signers, 0), at(signers, 1), at(signers, 2)]
        const [one, two, three] = [at(entries, 0), at(entries, 1), at(entries, 2)]

        async function event(
          signer: ConformanceEpochSigner,
          body: ConformanceEpochBody,
          parents: Array<string> = [head.epoch],
        ): Promise<ConformanceEpochSigned> {
          return await impl.createEpochEvent({ signer, did, head, parents, body })
        }

        async function folded(events: Array<ConformanceEpochSigned>) {
          const result = await impl.foldLog({ did, input: { chain, events } })
          if (!result.ok) {
            throw new Error(`log does not fold: ${result.reason}`)
          }
          return result
        }

        async function summary(events: Array<ConformanceEpochSigned>) {
          const result = await folded(events)
          return {
            deny: [...result.head.deny].sort(),
            members: [...result.head.members.entries()].sort(([x], [y]) => (x < y ? -1 : 1)),
            applied: [...result.applied].sort(),
            pending: result.pending,
            rejected: result.rejected,
          }
        }

        async function sameInEveryOrder(events: Array<ConformanceEpochSigned>) {
          const expected = await summary(events)
          for (const order of permutations(events)) {
            expect(await summary(order)).toEqual(expected)
          }
          return expected
        }

        return {
          icp,
          keys,
          head,
          root,
          first,
          second,
          third,
          one,
          two,
          three,
          event,
          folded,
          summary,
          sameInEveryOrder,
        }
      })

      test('a member cannot renew itself, even through a second add of the same key', async () => {
        const { root, first, one, event, folded } = await managementMembers()
        const fresh = impl.memberKeyPair()
        const member = { key: fresh.key, lease: 1_900_000_000 }
        const asKey = await event(root, { t: 'add', member: { ...member, did: fresh.did } })
        const asPeer = await event(root, {
          t: 'add',
          member: { ...member, did: impl.memberPeerDID(fresh.key) },
        })
        const parents = [digest(asKey), digest(asPeer)]
        const self: ConformanceEpochSigner = {
          member: { privateKey: fresh.privateKey, add: digest(asKey) },
        }
        const renewal = await event(
          self,
          { t: 'ren', add: digest(asPeer), lease: 2_000_000_000 },
          parents,
        )
        const result = await folded([asKey, asPeer, renewal])
        expect(result.rejected).toBe(1)
        expect(result.head.members.get(digest(asPeer))?.lease).toBe(1_900_000_000)
        const other = await event(
          first,
          { t: 'ren', add: digest(asPeer), lease: 2_000_000_000 },
          parents,
        )
        const control = await folded([asKey, asPeer, other])
        expect(control.rejected).toBe(0)
        expect(control.head.members.get(digest(asPeer))?.lease).toBe(2_000_000_000)
        const sameSigner = await event(
          self,
          { t: 'ren', add: one.add, lease: 2_000_000_000 },
          parents,
        )
        const sameSignerControl = await folded([asKey, asPeer, sameSigner])
        expect(sameSignerControl.rejected).toBe(0)
        expect(sameSignerControl.head.members.get(one.add)?.lease).toBe(2_000_000_000)
      })

      test('a member cannot add a member', async () => {
        const { keys, root, one, event, folded } = await managementMembers()
        const fresh = impl.memberKeyPair()
        const rootAdd = await event(root, {
          t: 'add',
          member: { did: fresh.did, key: fresh.key, lease: 1_900_000_000 },
        })
        const claimed = { ...rootAdd.event, by: one.add }
        const memberAdd = {
          event: claimed,
          sigs: await impl.signEvent({
            event: claimed as unknown as ConformanceEvent,
            privateKeys: [at(keys, 0).privateKey],
          }),
        }
        const refused = await folded([memberAdd])
        expect(refused.rejected).toBe(1)
        expect(refused.head.members.has(digest(memberAdd))).toBe(false)
        const control = await folded([rootAdd])
        expect(control.rejected).toBe(0)
        expect(control.head.members.get(digest(rootAdd))?.effective).toBe(true)
      })

      test('a member cannot revoke a member of its causal past, even a removed one', async () => {
        const { head, root, first, second, two, three, event, summary } = await managementMembers()
        const removal = await event(second, { t: 'rmv', add: three.add })
        const cases: Array<[ConformanceEpochSigned | null, string]> = [
          [null, two.did],
          [null, keyTarget(two.key)],
          [removal, three.did],
          [removal, keyTarget(three.key)],
        ]
        for (const [before, target] of cases) {
          const prior = before === null ? [] : [before]
          const parents = before === null ? [head.epoch] : [digest(before)]
          const refused = await event(first, { t: 'rev', target }, parents)
          const result = await summary([...prior, refused])
          expect(result.rejected).toBe(1)
          expect(result.deny).toEqual([])
          const byRoot = await summary([...prior, await event(root, { t: 'rev', target }, parents)])
          expect(byRoot.rejected).toBe(0)
          expect(byRoot.deny).toEqual([target])
        }
        expect(
          (await summary([await event(first, { t: 'rev', target: 'did:key:zEdge' })])).rejected,
        ).toBe(0)
      })

      test('an add whose DID is not a long-form peer carrying its Ed25519 pin is refused', async () => {
        const { root, event, summary } = await managementMembers()
        const fresh = impl.memberKeyPair()
        const peer = impl.memberPeerDID(fresh.key)
        const p256 = 'did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169'
        const cases: Array<[string, { did: string; key: string }]> = [
          ['a non-Ed25519 key', { did: p256, key: p256.slice('did:key:'.length) }],
          [
            'a short-form peer',
            { did: peer.slice(0, peer.indexOf(':', 'did:peer:4'.length)), key: fresh.key },
          ],
        ]
        for (const [, member] of cases) {
          const refused = await event(root, {
            t: 'add',
            member: { ...member, lease: 1_900_000_000 },
          })
          expect((await summary([refused])).rejected).toBe(1)
          expect((await summary([refused])).members).toEqual((await summary([])).members)
        }
        for (const memberDID of [peer, fresh.did]) {
          const added = await event(root, {
            t: 'add',
            member: { did: memberDID, key: fresh.key, lease: 1_900_000_000 },
          })
          expect((await summary([added])).rejected).toBe(0)
        }
      })

      test('an add pinning a root key is refused', async () => {
        const { icp, head, root, event, summary } = await managementMembers()
        const retired = at(icp.event.k as Array<string>, 0)
        for (const key of [at(head.keys, 0), retired]) {
          const refused = await event(root, {
            t: 'add',
            member: { did: `did:key:${key}`, key, lease: 1_900_000_000 },
          })
          const result = await summary([refused])
          expect(result.rejected).toBe(1)
          expect(result.members).toEqual((await summary([])).members)
        }
        const fresh = impl.memberKeyPair()
        const control = await event(root, {
          t: 'add',
          member: { did: fresh.did, key: fresh.key, lease: 1_900_000_000 },
        })
        expect((await summary([control])).rejected).toBe(0)
      })

      test('mutual removal removes both members, in every order', async () => {
        const { first, second, one, two, three, event, sameInEveryOrder } =
          await managementMembers()
        const expected = await sameInEveryOrder([
          await event(first, { t: 'rmv', add: two.add }),
          await event(second, { t: 'rmv', add: one.add }),
        ])
        expect(expected.rejected).toBe(0)
        const members = new Map(expected.members)
        expect(members.get(one.add)?.removed).toBe(true)
        expect(members.get(two.add)?.removed).toBe(true)
        expect(members.get(three.add)?.effective).toBe(true)
      })

      test('a removal cycle of three removes all three, in every order', async () => {
        const { first, second, third, one, two, three, event, sameInEveryOrder } =
          await managementMembers()
        const expected = await sameInEveryOrder([
          await event(first, { t: 'rmv', add: two.add }),
          await event(second, { t: 'rmv', add: three.add }),
          await event(third, { t: 'rmv', add: one.add }),
        ])
        expect(expected.rejected).toBe(0)
        for (const [, member] of expected.members) {
          expect(member.removed).toBe(true)
          expect(member.effective).toBe(false)
        }
      })

      test('copying an honest event onto a hostile branch changes nothing', async () => {
        const { keys, first, second, one, three, event, summary } = await managementMembers()
        const honest = await event(first, { t: 'ren', add: three.add, lease: 2_000_000_000 })
        const hostile = await event(second, { t: 'rmv', add: one.add })
        const expected = await summary([honest, hostile])
        expect(expected.rejected).toBe(0)
        const recopied = { event: { ...honest.event }, sigs: [...honest.sigs] }
        const resigned = {
          event: honest.event,
          sigs: await impl.signEvent({
            event: honest.event as ConformanceEvent,
            privateKeys: [at(keys, 1).privateKey],
          }),
        }
        for (const order of permutations([honest, hostile, recopied, resigned])) {
          expect(await summary(order)).toEqual(expected)
        }
        const rebased = { event: { ...honest.event, p: [digest(hostile)] }, sigs: honest.sigs }
        expect(await summary([honest, hostile, rebased])).toEqual({ ...expected, rejected: 1 })
      })

      test('a root add merged with a concurrent revoke of the same key yields no effective member', async () => {
        const { root, first, event, sameInEveryOrder } = await managementMembers()
        const fresh = impl.memberKeyPair()
        for (const signer of [root, first]) {
          for (const target of [keyTarget(fresh.key), fresh.did]) {
            const added = await event(root, {
              t: 'add',
              member: { did: fresh.did, key: fresh.key, lease: 1_900_000_000 },
            })
            const expected = await sameInEveryOrder([
              added,
              await event(signer, { t: 'rev', target }),
            ])
            expect(expected.rejected).toBe(0)
            expect(expected.applied).toHaveLength(2)
            const member = new Map(expected.members).get(digest(added))
            expect(member?.removed).toBe(false)
            expect(member?.effective).toBe(false)
          }
        }
      })
    })
  })
}

export type ControllerImplementationCreateInceptionParams = { seed: Uint8Array; profile: number }

export type ControllerImplementationFoldLogParams = { did: string; input: ConformanceLog }

export type ControllerImplementationResolveBranchesParams = {
  did: string
  chains: Array<Array<ConformanceSigned>>
}

export type ControllerImplementationEnumerateProfilesParams = { seed: Uint8Array; count: number }

export type ControllerImplementationRecoveryPrivateKeyParams = { seed: Uint8Array; profile: number }

export type ControllerImplementationSignEventParams = {
  event: ConformanceEvent
  privateKeys: Array<Uint8Array>
}
