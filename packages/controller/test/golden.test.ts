import { readFileSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { compositeSign } from '@kokuin/crypto'
import { checkGolden, type GoldenCase, goldenError, writeGoldenJSON } from '@kokuin/test-utils'
import {
  type DIDDoc,
  encodePeer4,
  encodePublicKey,
  type MemberQuery,
  normalizeDID,
  verifyToken,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import { foldEpochDetailed } from '../src/epoch.js'
import { createAdd, createRemove, createRenew, createRevoke } from '../src/epoch-events.js'
import { ControllerErrors } from '../src/error-registry.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { type FoldResult, foldLog, type KeyState } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { authoritativeLogWithin, createMemoryLogStore } from '../src/history.js'
import { MAX_LOG_EVENTS } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { createControllerResolverWithin } from '../src/resolver.js'
import { createSubjectRevoke, subjectRevokeIndices } from '../src/subject-revoke.js'
import { memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const file = fileURLToPath(new URL('./golden/controller.json', import.meta.url))
const CONTEXT = 'Controller resolver'
const seed = new Uint8Array(32).fill(1)
const profile = 0
const LEASE = 1_800_000_000

type Json = unknown
type Peer = { did: string; key: string; privateKey: Uint8Array }

const peerSeed = new Uint8Array(32).fill(9)

async function peer(name: string): Promise<Peer> {
  const { privateKey, publicKey } = deriveKeyPair({
    seed: peerSeed,
    path: `m/44'/876'/${name}'`,
    alg: 'EdDSA',
  })
  return {
    did: memberDID(encodePublicKey({ publicKey, alg: 'EdDSA' })),
    key: encodePublicKey({ publicKey, alg: 'EdDSA' }),
    privateKey,
  }
}

function rootKey(gen: number, seq: number) {
  return deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq }),
    alg: 'ML-DSA-65-Ed25519',
  })
}

function rootEncoded(gen: number, seq: number): string {
  return encodePublicKey({ publicKey: rootKey(gen, seq).publicKey, alg: 'ML-DSA-65-Ed25519' })
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex')
}

function json<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function stateOf(state: KeyState): Json {
  return {
    did: state.did,
    gen: state.gen,
    seq: state.seq,
    keyGen: state.keyGen,
    keySeq: state.keySeq,
    keys: state.keys,
    agreement: state.agreement,
    agreementHistory: state.agreementHistory,
    next: state.next,
    recovery: state.recovery,
    deny: [...state.deny],
    members: [...state.members.values()].map((member) => {
      return {
        did: member.did,
        key: member.key,
        add: member.add,
        lease: member.lease,
        removed: member.removed,
        effective: member.effective,
      }
    }),
    tombstones: [...(state.tombstones?.values() ?? [])],
    epoch: state.epoch,
    saturated: state.saturated,
    digest: state.digest,
  }
}

function foldOf(result: FoldResult): Json {
  if (!result.ok) return { ok: false, reason: result.reason, index: result.index }
  return {
    ok: true,
    states: result.states.map(stateOf),
    head: stateOf(result.head),
    applied: result.applied,
    pending: result.pending,
    rejected: result.rejected,
  }
}

async function foldCase(name: string, did: string, log: ControllerLog): Promise<GoldenCase> {
  const input = json({ did, log })
  const expected = await foldLog({ did: input.did, input: input.log })
  const foldScope = new ControllerFoldScope()
  const params = { did: input.did, input: input.log, foldScope }
  expect(await foldLog(params)).toEqual(expected)
  expect(await foldLog(params)).toEqual(expected)
  if (Array.isArray(input.log?.chain)) {
    const prefixScope = new ControllerFoldScope()
    await foldLog({
      did: input.did,
      input: { chain: input.log.chain, events: [] },
      foldScope: prefixScope,
    })
    for (let length = 0; length <= input.log.chain.length; length++) {
      const prefix = {
        did: input.did,
        input: { chain: input.log.chain.slice(0, length), events: [] },
      }
      expect(await foldLog({ ...prefix, foldScope: prefixScope })).toEqual(await foldLog(prefix))
    }
  }
  return {
    name,
    input: { kind: 'fold', ...input },
    expected: foldOf(expected),
  }
}

type EpochInput = {
  did: string
  chain: Array<SignedEvent>
  events: Array<unknown>
  trusted?: Array<unknown>
  limits?: { MAX_EPOCH_EVENTS: number }
}

async function epochCase(name: string, params: EpochInput): Promise<GoldenCase> {
  const input = json(params)
  const chain = await foldLog({ did: input.did, input: { chain: input.chain, events: [] } })
  if (!chain.ok) throw new Error(`${name}: chain does not fold`)
  const detail = await foldEpochDetailed({
    did: input.did,
    chainStates: chain.states,
    events: input.events,
    trusted: input.trusted,
    limits: input.limits,
  })
  const expected = detail.ok
    ? {
        ok: true,
        head: stateOf(detail.head),
        applied: detail.applied,
        pending: detail.pending,
        rejected: detail.rejected,
        reasons: [...detail.reasons.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
        authentic: [...detail.authentic.entries()].map(([digest, copy]) => [digest, copy.sigs]),
      }
    : { ok: false, reason: detail.reason }
  return { name, input: { kind: 'epoch', ...input }, expected }
}

type AuthoritativeInput = {
  did: string
  loaded: unknown
  seen?: ControllerLog
  limits?: { MAX_EPOCH_EVENTS: number }
}

async function authoritativeCase(name: string, params: AuthoritativeInput): Promise<GoldenCase> {
  const input = json(params)
  let expected: Json
  try {
    const settled = await authoritativeLogWithin({
      params: {
        did: input.did,
        loaded: input.loaded as ControllerLog,
        seen: input.seen,
        context: CONTEXT,
      },
      limits: input.limits,
    })
    expected = { log: json(settled.log), result: foldOf(settled.result) }
  } catch (error) {
    expected = goldenError(error)
  }
  return { name, input: { kind: 'authoritative', ...input }, expected }
}

type ResolveCall =
  | { method: 'resolve' | 'resolveHistoric'; header: { kid?: unknown } }
  | { method: 'resolveDenySet' | 'resolveAgreementKey' }
  | { method: 'resolveMember' | 'resolveMemberHistoric'; member: MemberQuery }

type ResolveInput = {
  did: string
  logs: Record<string, unknown>
  seen?: ControllerLog
  limits?: { MAX_EPOCH_EVENTS: number }
  call: ResolveCall
}

async function resolveCase(name: string, params: ResolveInput): Promise<GoldenCase> {
  const input = json(params)
  const history = createMemoryLogStore()
  if (input.seen !== undefined) {
    const seen = input.seen
    await history.merge({ did: input.did, update: async () => seen })
  }
  const resolver = createControllerResolverWithin({
    options: {
      loadLog: async (did) => input.logs[did] as ControllerLog | undefined,
      history,
    },
    limits: input.limits,
  })
  const { did, call } = input
  let expected: Json
  try {
    switch (call.method) {
      case 'resolve':
      case 'resolveHistoric': {
        const header = { ...(call.header as { kid?: string }), keyPurpose: 'authority' as const }
        const key =
          call.method === 'resolve'
            ? await resolver.resolve({ did, header })
            : await resolver.resolveHistoric?.({ did, header })
        if (key === undefined) throw new Error('resolveHistoric missing')
        expected = { alg: key.alg, publicKey: hex(key.publicKey) }
        break
      }
      case 'resolveDenySet': {
        const deny = await resolver.resolveDenySet?.(did)
        if (deny === undefined) throw new Error('resolveDenySet missing')
        expected = { deny: [...deny].sort() }
        break
      }
      case 'resolveAgreementKey': {
        const keys = await resolver.resolveAgreementKey?.(did)
        if (keys === undefined) throw new Error('resolveAgreementKey missing')
        expected = { keys: keys.map((key) => ({ alg: key.alg, publicKey: hex(key.publicKey) })) }
        break
      }
      case 'resolveMember': {
        const member = await resolver.resolveMember?.({ subject: did, member: call.member })
        if (member === undefined) throw new Error('resolveMember missing')
        expected = {
          leafKey: { alg: member.leafKey.alg, publicKey: hex(member.leafKey.publicKey) },
          authorityKey: {
            alg: member.authorityKey.alg,
            publicKey: hex(member.authorityKey.publicKey),
          },
          lease: member.lease,
        }
        break
      }
      case 'resolveMemberHistoric': {
        const member = await resolver.resolveMemberHistoric?.({
          subject: did,
          member: call.member,
        })
        if (member === undefined) throw new Error('resolveMemberHistoric missing')
        expected = {
          leafKey: { alg: member.leafKey.alg, publicKey: hex(member.leafKey.publicKey) },
          authorityKey: {
            alg: member.authorityKey.alg,
            publicKey: hex(member.authorityKey.publicKey),
          },
          lease: member.lease,
          removed: member.removed,
        }
        break
      }
    }
  } catch (error) {
    expected = goldenError(error)
  }
  return { name, input: { kind: 'resolve', ...input }, expected }
}

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')

function signRaw(header: Record<string, unknown>, payload: unknown, privateKey: Uint8Array) {
  const data = `${b64u({ typ: 'JWT', alg: privateKey.length === 64 ? 'ML-DSA-65-Ed25519' : 'EdDSA', ...header })}.${b64u(payload)}`
  const signature =
    privateKey.length === 64
      ? compositeSign({ message: Buffer.from(data), privateKey })
      : ed25519.sign(Buffer.from(data), privateKey)
  return `${data}.${Buffer.from(signature).toString('base64url')}`
}

type TokenInput = { token: string; logs: Record<string, unknown>; historic: boolean }

async function tokenCase(name: string, params: TokenInput): Promise<GoldenCase> {
  const input = json(params)
  const resolver = createControllerResolverWithin({
    options: {
      loadLog: async (did) => input.logs[did] as ControllerLog | undefined,
    },
  })
  let expected: Json
  try {
    const verified = await verifyToken({
      keyPurpose: 'authority',
      token: input.token,
      methods: [resolver],
      historic: input.historic,
    })
    expected = {
      verified: true,
      publicKey: hex(verified.verifiedPublicKey),
      payload: verified.payload,
    }
  } catch (error) {
    expected = goldenError(error)
  }
  return { name, input: { kind: 'token', ...input }, expected }
}

async function signed(event: unknown, keys: Array<Uint8Array>): Promise<SignedEvent> {
  return {
    event,
    sigs: await signEvent(
      event as never,
      keys.map((privateKey) => ({
        alg: privateKey.length === 64 ? 'ML-DSA-65-Ed25519' : 'EdDSA',
        privateKey,
      })),
    ),
  } as SignedEvent
}

async function controllerCases(): Promise<Array<GoldenCase>> {
  const cases: Array<GoldenCase> = []
  const empty = { members: [], deny: [] }
  const icp = await createInception({ seed, profile })
  const did = didFromInception(icp.event)
  const rot1 = await createRotate({ seed, profile, did, prior: icp.event, snapshot: empty })
  const rot2 = await createRotate({
    seed,
    profile,
    did,
    prior: rot1.event,
    snapshot: { members: [], deny: [keyTarget(rootEncoded(0, 0))] },
  })
  const reset = await createReset({ seed, profile, gen: 1 })
  const d1 = await peer('1')
  const d2 = await peer('2')
  const d3 = await peer('3')

  cases.push(await foldCase('genesis: inception only', did, { chain: [icp], events: [] }))
  cases.push(
    await foldCase('rotation: two rotates retiring the inception key', did, {
      chain: [icp, rot1, rot2],
      events: [],
    }),
  )
  cases.push(
    await foldCase('reset: blind reset after two rotates', did, {
      chain: [icp, rot1, rot2, reset],
      events: [],
    }),
  )
  const other = await createInception({ seed: new Uint8Array(32).fill(2), profile })
  cases.push(
    await foldCase('genesis: inception of another DID', did, { chain: [other], events: [] }),
  )

  cases.push(await foldCase('chain: empty log', did, { chain: [], events: [] }))
  const malformedLog = { chain: 'x', events: [] } as unknown as ControllerLog
  cases.push(await foldCase('chain: malformed log', did, malformedLog))
  cases.push(
    await foldCase('chain: inception without signatures', did, {
      chain: [{ event: icp.event } as unknown as SignedEvent],
      events: [],
    }),
  )
  const flipped = (sig: string) =>
    `${sig.slice(0, 10)}${sig[10] === 'A' ? 'B' : 'A'}${sig.slice(11)}`
  cases.push(
    await foldCase('chain: rotate with a forged signature', did, {
      chain: [icp, { ...rot1, sigs: rot1.sigs.map(flipped) }],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: rotate signature with base64 padding', did, {
      chain: [icp, { ...rot1, sigs: rot1.sigs.map((sig) => `${sig}==`) }],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: rotate out of sequence', did, { chain: [icp, rot2], events: [] }),
  )
  const k01 = rootKey(0, 1)
  const noSnapshot = { ...rot1.event, m: undefined, d: undefined }
  cases.push(
    await foldCase('chain: rotate without a snapshot', did, {
      chain: [icp, await signed(json(noSnapshot), [k01.privateKey])],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: rotate denying the key it establishes', did, {
      chain: [
        icp,
        await signed(json({ ...rot1.event, d: [keyTarget(rootEncoded(0, 1))] }), [k01.privateKey]),
      ],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: snapshot member pinning a root key', did, {
      chain: [
        icp,
        await signed(
          json({
            ...rot1.event,
            m: [
              {
                did: memberDID(rootEncoded(0, 0)),
                key: rootEncoded(0, 0),
                add: 'zAdd',
                lease: LEASE,
              },
            ],
          }),
          [k01.privateKey],
        ),
      ],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: snapshot member DID not carrying its key', did, {
      chain: [
        icp,
        await signed(
          json({ ...rot1.event, m: [{ did: d1.did, key: d2.key, add: 'zAdd', lease: LEASE }] }),
          [k01.privateKey],
        ),
      ],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: snapshot dropping a retired key denial', did, {
      chain: [
        icp,
        rot1,
        rot2,
        await createRotate({ seed, profile, did, prior: rot2.event, snapshot: empty }),
      ],
      events: [],
    }),
  )
  const unknown = (crit: unknown) =>
    json({ v: 1, t: 'zzz', i: did, g: 0, s: 1, p: digestOf(icp.event), crit })
  cases.push(
    await foldCase('chain: unknown critical event', did, {
      chain: [icp, { event: unknown(true), sigs: [] } as unknown as SignedEvent],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: unknown event without a criticality flag', did, {
      chain: [icp, { event: unknown(undefined), sigs: [] } as unknown as SignedEvent],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: unknown non-critical event is skipped', did, {
      chain: [icp, { event: unknown(false), sigs: [] } as unknown as SignedEvent, rot1],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: event naming a different controller', did, {
      chain: [icp, { ...rot1, event: { ...rot1.event, i: other.event.k[0] } }],
      events: [],
    }),
  )

  const head0 = await foldLog({ did, input: { chain: [icp], events: [] } })
  if (!head0.ok) throw new Error('inception does not fold')
  const base = { did, head: head0.head }
  const add = (member: Peer, parents: Array<string>) =>
    createAdd({
      ...base,
      parents,
      seed,
      profile,
      member: { did: member.did, key: member.key, lease: LEASE },
    })
  const epoch0 = head0.head.epoch
  const add1 = await add(d1, [epoch0])
  const add2 = await add(d2, [epoch0])
  const add3 = await add(d3, [epoch0])
  const [a1, a2, a3] = [add1, add2, add3].map((event) => digestOf(event.event)) as [
    string,
    string,
    string,
  ]
  const root = { root: { seed, profile } }
  const asD1 = { member: { authorityPrivateKey: memberAuthorityPrivateKey(d1.key), add: a1 } }
  const rev2 = await createRevoke({ ...base, parents: [a1, a2], signer: root, target: d2.did })
  const renew2 = await createRenew({
    ...base,
    parents: [a1, a2],
    signer: asD1,
    add: a2,
    lease: LEASE + 10,
  })
  const remove3 = await createRemove({ ...base, parents: [a1, a3], signer: asD1, add: a3 })
  const revKey = await createRevoke({
    ...base,
    parents: [epoch0],
    signer: root,
    target: keyTarget('zSomeRetiredKey'),
  })
  const peerEvents = [add1, add2, add3, rev2, renew2, remove3, revKey]
  cases.push(
    await epochCase('epoch: peer adds, renew, remove and revoke', {
      did,
      chain: [icp],
      events: peerEvents,
    }),
  )
  cases.push(
    await epochCase('epoch: presentation order and duplicates do not matter', {
      did,
      chain: [icp],
      events: [...peerEvents].reverse().concat([add1, rev2]),
    }),
  )
  cases.push(
    await foldCase('fold: chain with the peer epoch', did, {
      chain: [icp],
      events: peerEvents,
    }),
  )

  const selfRenew = await createRenew({
    ...base,
    parents: [a1],
    signer: asD1,
    add: a1,
    lease: LEASE + 1,
  })
  const selfRemove = await createRemove({ ...base, parents: [a1], signer: asD1, add: a1 })
  const memberRevokes = await createRevoke({
    ...base,
    parents: [a1, a2],
    signer: asD1,
    target: d2.did,
  })
  const unknownTarget = await createRenew({
    ...base,
    parents: [a1],
    signer: asD1,
    add: 'zNobody',
    lease: LEASE,
  })
  const memberAdd = await signed(
    json({
      v: 1,
      t: 'add',
      i: did,
      g: 0,
      e: epoch0,
      p: [a1],
      crit: true,
      by: a1,
      did: d3.did,
      key: d3.key,
      lease: LEASE,
    }),
    [memberAuthorityPrivateKey(d1.key)],
  )
  const rootKeyAdd = await add(
    {
      did: memberDID(rootEncoded(0, 0)),
      key: rootEncoded(0, 0),
      privateKey: rootKey(0, 0).privateKey,
    },
    [epoch0],
  )
  const committedKeyAdd = await add(
    {
      did: memberDID(rootEncoded(0, 1)),
      key: rootEncoded(0, 1),
      privateKey: rootKey(0, 1).privateKey,
    },
    [epoch0],
  )
  const mismatchAdd = await add({ ...d1, key: d2.key }, [epoch0])
  const duplicateAdd = await createAdd({
    ...base,
    parents: [a1],
    seed,
    profile,
    member: { did: d1.did, key: d1.key, lease: LEASE + 5 },
  })
  const deniedAdd = await createAdd({
    ...base,
    parents: [digestOf(rev2.event)],
    seed,
    profile,
    member: { did: d2.did, key: d2.key, lease: LEASE },
  })
  const revokeRootKey = await createRevoke({
    ...base,
    parents: [epoch0],
    signer: root,
    target: keyTarget(rootEncoded(0, 0)),
  })
  const forged = { ...add3, sigs: add3.sigs.map(flipped) }
  const strangerSigned = await createRenew({
    ...base,
    parents: [a1],
    signer: { member: { authorityPrivateKey: memberAuthorityPrivateKey(d3.key), add: a1 } },
    add: a2,
    lease: LEASE,
  })
  const notMember = await createRenew({
    ...base,
    parents: [epoch0],
    signer: {
      member: { authorityPrivateKey: memberAuthorityPrivateKey(d1.key), add: 'zNotAnAdd' },
    },
    add: a1,
    lease: LEASE,
  })
  const otherGeneration = json({ ...add1, event: { ...add1.event, g: 7 } })
  const otherController = json({ ...add1, event: { ...add1.event, i: 'did:kokuin:zElse' } })
  const missingParent = await createRevoke({
    ...base,
    parents: ['zMissingParent'],
    signer: root,
    target: 'did:key:zGone',
  })
  const pendingChild = await createRevoke({
    ...base,
    parents: [digestOf(missingParent.event)],
    signer: root,
    target: 'did:key:zGoneToo',
  })
  cases.push(
    await epochCase('epoch: refusals and their reasons', {
      did,
      chain: [icp],
      events: [
        add1,
        add2,
        rev2,
        selfRenew,
        selfRemove,
        memberRevokes,
        unknownTarget,
        memberAdd,
        rootKeyAdd,
        committedKeyAdd,
        mismatchAdd,
        duplicateAdd,
        deniedAdd,
        revokeRootKey,
        forged,
        strangerSigned,
        notMember,
        otherGeneration,
        otherController,
        missingParent,
        pendingChild,
        { event: { t: 'add' }, sigs: [] },
        'not an event',
        { ...add1, recoveryKey: 'zKey' },
      ],
    }),
  )

  const epochHead = await foldLog({ did, input: { chain: [icp], events: [add1, add2, rev2] } })
  if (!epochHead.ok) throw new Error('peer epoch does not fold')
  const settle = await createRotate({
    seed,
    profile,
    did,
    state: epochHead.head,
    prior: icp.event,
    snapshot: {
      members: [...epochHead.head.members.values()].map(({ did, key, add, lease }) => {
        return { did, key, add, lease }
      }),
      deny: [...epochHead.head.deny],
    },
  })
  const head1 = await foldLog({ did, input: { chain: [icp, settle], events: [] } })
  if (!head1.ok) throw new Error('settlement does not fold')
  const nextEpochRevoke = await createRevoke({
    did,
    head: head1.head,
    parents: [head1.head.epoch],
    signer: { member: { authorityPrivateKey: memberAuthorityPrivateKey(d1.key), add: a1 } },
    target: 'did:key:zEdgeHolder',
  })
  const crossParent = await createRevoke({
    did,
    head: head1.head,
    parents: [epoch0],
    signer: root,
    target: 'did:key:zCross',
  })
  cases.push(
    await epochCase('epoch transition: settlement carries the epoch, old events are ignored', {
      did,
      chain: [icp, settle],
      events: [add3, rev2, nextEpochRevoke, crossParent],
    }),
  )
  cases.push(
    await foldCase('epoch transition: fold of the settled chain', did, {
      chain: [icp, settle],
      events: [nextEpochRevoke, add3],
    }),
  )
  const resetWithSnapshot = await createReset({
    seed,
    profile,
    gen: 1,
    snapshot: { members: [{ did: d1.did, key: d1.key, add: a1, lease: LEASE }], deny: [d2.did] },
  })
  cases.push(
    await foldCase('epoch transition: reset carrying a snapshot', did, {
      chain: [icp, settle, resetWithSnapshot],
      events: [nextEpochRevoke],
    }),
  )

  const limits = { MAX_EPOCH_EVENTS: 2 }
  cases.push(
    await epochCase('saturation: three applied events over a limit of two', {
      did,
      chain: [icp],
      events: [add1, add2, add3],
      limits,
    }),
  )
  cases.push(
    await epochCase('saturation: two applied events at a limit of two', {
      did,
      chain: [icp],
      events: [add1, add2],
      limits,
    }),
  )
  const bogus = Array.from({ length: 65 }, (_, index) => {
    const sig = new Uint8Array(64)
    sig[0] = index
    return { ...add1, sigs: [Buffer.from(sig).toString('base64url')] }
  })
  cases.push(
    await foldCase('request limit: too many failed signatures', did, {
      chain: [icp],
      events: bogus,
    }),
  )
  cases.push(
    await foldCase('request limit: sixty-four failed signatures still fold', did, {
      chain: [icp],
      events: bogus.slice(0, 64).concat([add1]),
    }),
  )
  const logs = (log: ControllerLog) => ({ [did]: log })
  const saturatedLog = { chain: [icp], events: [add1, add2, add3] }
  for (const method of ['resolve', 'resolveHistoric'] as const) {
    cases.push(
      await resolveCase(`saturation: ${method} refuses`, {
        did,
        logs: logs(saturatedLog),
        limits,
        call: { method, header: {} },
      }),
    )
  }
  cases.push(
    await resolveCase('saturation: resolveDenySet refuses', {
      did,
      logs: logs(saturatedLog),
      limits,
      call: { method: 'resolveDenySet' },
    }),
  )
  cases.push(
    await authoritativeCase('saturation: remembered log keeps limit plus one events', {
      did,
      loaded: { chain: [icp], events: [add1, add2, add3, rev2] },
      limits,
    }),
  )

  cases.push(
    await authoritativeCase('history: truncated chain is refused', {
      did,
      loaded: { chain: [icp, rot1], events: [] },
      seen: { chain: [icp, rot1, rot2], events: [] },
    }),
  )
  cases.push(
    await authoritativeCase('history: extending chain is accepted', {
      did,
      loaded: { chain: [icp, rot1, rot2], events: [] },
      seen: { chain: [icp, rot1], events: [] },
    }),
  )
  cases.push(
    await authoritativeCase('history: withheld epoch revoke is remembered', {
      did,
      loaded: { chain: [icp], events: [add1] },
      seen: { chain: [icp], events: [add1, add2, rev2] },
    }),
  )
  const rot1Fork = await createRotate({
    seed,
    profile,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: ['did:key:zFork'] },
  })
  cases.push(
    await authoritativeCase('history: fork is refused', {
      did,
      loaded: { chain: [icp, rot1Fork], events: [] },
      seen: { chain: [icp, rot1], events: [] },
    }),
  )
  cases.push(
    await authoritativeCase('history: reset outranks a longer chain', {
      did,
      loaded: { chain: [icp, reset], events: [] },
      seen: { chain: [icp, rot1, rot2], events: [add1] },
    }),
  )
  cases.push(
    await authoritativeCase('history: stale chain under a reset is refused', {
      did,
      loaded: { chain: [icp, rot1, rot2], events: [] },
      seen: { chain: [icp, reset], events: [] },
    }),
  )
  cases.push(
    await authoritativeCase('history: first encounter', {
      did,
      loaded: { chain: [icp, rot1], events: [add1, 'junk'] },
    }),
  )
  const eventCount = MAX_LOG_EVENTS + 1
  const oversized = await authoritativeCase('history: loaded log exceeds request limits', {
    did,
    loaded: { chain: [], events: Array(eventCount).fill(null) },
  })
  cases.push({ ...oversized, input: { kind: 'authoritative', did, eventCount } })
  cases.push(
    await authoritativeCase('history: malformed loaded log', {
      did,
      loaded: { chain: 'x', events: [] },
    }),
  )
  cases.push(
    await authoritativeCase('history: loaded chain that does not fold', {
      did,
      loaded: { chain: [icp, rot2], events: [] },
    }),
  )
  cases.push(
    await resolveCase('history: resolver refuses a truncated log', {
      did,
      logs: logs({ chain: [icp, rot1], events: [] }),
      seen: { chain: [icp, rot1, rot2], events: [] },
      call: { method: 'resolve', header: {} },
    }),
  )
  cases.push(
    await resolveCase('history: resolver answers a withheld revoke from memory', {
      did,
      logs: logs({ chain: [icp], events: [add1] }),
      seen: { chain: [icp], events: [add1, add2, rev2] },
      call: { method: 'resolveDenySet' },
    }),
  )

  const rotated = { chain: [icp, rot1, rot2], events: [] }
  const kid = (key: string) => ({ kid: keyTarget(key) })
  const resolveCalls: Array<[string, ControllerLog, ResolveCall]> = [
    ['resolve: head key without kid', rotated, { method: 'resolve', header: {} }],
    ['resolve: head key by kid', rotated, { method: 'resolve', header: kid(rootEncoded(0, 2)) }],
    [
      'resolve: rotated-away key is not current',
      rotated,
      { method: 'resolve', header: kid(rootEncoded(0, 1)) },
    ],
    [
      'resolveHistoric: rotated-away key',
      rotated,
      { method: 'resolveHistoric', header: kid(rootEncoded(0, 1)) },
    ],
    [
      'resolveHistoric: revoked key',
      rotated,
      { method: 'resolveHistoric', header: kid(rootEncoded(0, 0)) },
    ],
    [
      'resolveHistoric: key of a superseded generation',
      { chain: [icp, rot1, reset], events: [] },
      { method: 'resolveHistoric', header: kid(rootEncoded(0, 1)) },
    ],
    [
      'resolve: kid without fragment',
      rotated,
      { method: 'resolve', header: { kid: rootEncoded(0, 2) } },
    ],
    ['resolve: non-string kid', rotated, { method: 'resolve', header: { kid: 7 } }],
    ['resolveDenySet: chain and epoch denials', rotated, { method: 'resolveDenySet' }],
    [
      'resolveDenySet: epoch denials',
      { chain: [icp], events: peerEvents },
      { method: 'resolveDenySet' },
    ],
    ['resolveAgreementKey: head agreement key', rotated, { method: 'resolveAgreementKey' }],
  ]
  const memberLog = { chain: [icp], events: peerEvents }
  const member = (who: Peer, addDigest: string, gen = 0): MemberQuery => {
    return { did: who.did, add: addDigest, gen }
  }
  resolveCalls.push(
    [
      'resolveMember: effective member',
      memberLog,
      { method: 'resolveMember', member: member(d1, a1) },
    ],
    [
      'resolveMember: denied member',
      memberLog,
      { method: 'resolveMember', member: member(d2, a2) },
    ],
    [
      'resolveMember: removed member',
      memberLog,
      { method: 'resolveMember', member: member(d3, a3) },
    ],
    [
      'resolveMember: another generation',
      memberLog,
      { method: 'resolveMember', member: member(d1, a1, 1) },
    ],
    [
      'resolveMember: incarnation of another DID',
      memberLog,
      { method: 'resolveMember', member: member(d3, a1) },
    ],
    [
      'resolveMember: unknown incarnation',
      memberLog,
      { method: 'resolveMember', member: member(d1, 'zNoSuchAdd') },
    ],
    [
      'resolveMemberHistoric: effective member',
      memberLog,
      { method: 'resolveMemberHistoric', member: member(d1, a1) },
    ],
    [
      'resolveMemberHistoric: removed member',
      memberLog,
      { method: 'resolveMemberHistoric', member: member(d3, a3) },
    ],
    [
      'resolveMemberHistoric: denied member',
      memberLog,
      { method: 'resolveMemberHistoric', member: member(d2, a2) },
    ],
    [
      'resolveMemberHistoric: tombstoned member after a settlement',
      {
        chain: [
          icp,
          await createRotate({
            seed,
            profile,
            did,
            state: head0.head,
            prior: icp.event,
            snapshot: {
              members: [{ did: d1.did, key: d1.key, add: a1, lease: LEASE }],
              removed: [{ did: d3.did, key: d3.key, add: a3, lease: LEASE }],
              deny: [],
            },
          }),
        ],
        events: [],
      },
      { method: 'resolveMemberHistoric', member: member(d3, a3) },
    ],
  )
  for (const [name, log, call] of resolveCalls) {
    cases.push(await resolveCase(name, { did, logs: logs(log), call }))
  }
  cases.push(
    await resolveCase('resolve: unknown DID', {
      did: 'did:kokuin:zUnknown',
      logs: logs(rotated),
      call: { method: 'resolve', header: {} },
    }),
  )
  cases.push(
    await resolveCase('resolve: empty chain is an unknown DID', {
      did,
      logs: logs({ chain: [], events: [] }),
      call: { method: 'resolve', header: {} },
    }),
  )
  cases.push(
    await resolveCase('resolve: log that does not fold', {
      did,
      logs: logs({ chain: [icp, rot2], events: [] }),
      call: { method: 'resolve', header: {} },
    }),
  )

  const payload = { iss: did, sub: did, hello: 'world' }
  const tokenAt = (
    gen: number,
    seq: number,
    header: Record<string, unknown> = kid(rootEncoded(gen, seq)),
  ) => signRaw(header, payload, rootKey(gen, seq).privateKey)
  const tokens: Array<[string, string, ControllerLog, boolean]> = [
    ['token: current key verifies', tokenAt(0, 2), rotated, false],
    ['token: current key without kid verifies', tokenAt(0, 2, {}), rotated, false],
    ['token: rotated-away key is refused live', tokenAt(0, 1), rotated, false],
    ['token: rotated-away key verifies historic', tokenAt(0, 1), rotated, true],
    ['token: retired root key is refused historic', tokenAt(0, 0), rotated, true],
    [
      'token: key of a superseded generation is refused',
      tokenAt(0, 1),
      { chain: [icp, rot1, reset], events: [] },
      true,
    ],
    [
      'token: wrong signing key under a current kid',
      signRaw(kid(rootEncoded(0, 2)), payload, rootKey(0, 1).privateKey),
      rotated,
      false,
    ],
    [
      'token: inception key verifies at genesis',
      tokenAt(0, 0),
      { chain: [icp], events: [] },
      false,
    ],
  ]
  for (const [name, token, log, historic] of tokens) {
    cases.push(await tokenCase(name, { token, logs: logs(log), historic }))
  }

  const subjectRevoke = await createSubjectRevoke({
    seed,
    profile,
    did,
    chain: [icp],
    events: [],
    subject: d1.did,
  })
  const afterRevoke = await createRotate({
    seed,
    profile,
    did,
    prior: subjectRevoke.event,
    snapshot: { members: [], deny: [d1.did] },
  })
  const cleared = await createRotate({
    seed,
    profile,
    did,
    prior: afterRevoke.event,
    snapshot: empty,
  })
  const again = await createSubjectRevoke({
    seed,
    profile,
    did,
    chain: [icp, subjectRevoke, afterRevoke, cleared],
    events: [],
    subject: d1.did,
  })
  for (const [name, chain] of [
    ['subject revoke: first revoke', [icp, subjectRevoke, afterRevoke]],
    [
      'subject revoke: revoked, cleared and revoked again',
      [icp, subjectRevoke, afterRevoke, cleared, again],
    ],
    ['subject revoke: invalid chain', [icp, rot2]],
  ] as Array<[string, Array<SignedEvent>]>) {
    const input = json({ did, chain, subject: d1.did })
    cases.push({
      name,
      input: { kind: 'subjectRevoke', ...input },
      expected: await subjectRevokeIndices(input),
    })
  }
  const rotatedOnce = await foldLog({ did, input: { chain: [icp, rot1], events: [] } })
  if (!rotatedOnce.ok) throw new Error('rotation does not fold')
  const epochRevoke = await createRevoke({
    did,
    head: rotatedOnce.head,
    parents: [rotatedOnce.head.epoch],
    signer: root,
    target: keyTarget(rootEncoded(0, 0)),
  })
  const epochRevoked = { chain: [icp, rot1], events: [epochRevoke] }
  cases.push(
    await tokenCase('token: rotated-away key revoked in the epoch is refused historic', {
      token: tokenAt(0, 0),
      logs: logs(epochRevoked),
      historic: true,
    }),
  )
  cases.push(
    await tokenCase('token: rotated-away key verifies historic before the epoch revoke', {
      token: tokenAt(0, 0),
      logs: logs({ chain: [icp, rot1], events: [] }),
      historic: true,
    }),
  )
  cases.push(
    await resolveCase('resolveHistoric: rotated-away key revoked in the epoch', {
      did,
      logs: logs(epochRevoked),
      call: { method: 'resolveHistoric', header: kid(rootEncoded(0, 0)) },
    }),
  )

  const k00 = rootKey(0, 0)
  for (const [label, patch] of [
    ['a string generation', { g: '0' }],
    ['an object generation', { g: {} }],
    ['a non-zero sequence', { s: 1 }],
  ] as Array<[string, Record<string, unknown>]>) {
    const forged = await signed(json({ ...icp.event, ...patch }), [k00.privateKey])
    cases.push(
      await foldCase(
        `genesis: inception with ${label} is refused`,
        didFromInception(forged.event as never),
        { chain: [forged], events: [] },
      ),
    )
  }

  const peerDoc = (keys: Array<string>): DIDDoc => {
    return {
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: keys.map((key, index) => {
        return { id: `#key-${index}`, type: 'Multikey', publicKeyMultibase: key }
      }),
      authentication: keys.map((_, index) => `#key-${index}`),
    } as DIDDoc
  }
  const peerOf = (keys: Array<string>) => {
    const [key] = keys
    return keys.length === 1 && key != null ? memberDID(key) : encodePeer4(peerDoc(keys)).longForm
  }
  const d4 = await peer('4')
  const peer4 = peerOf([d4.key])
  const peer4Short = peer4.slice(0, peer4.indexOf(':', 'did:peer:4'.length))
  const oddKey = (length: number) =>
    encodePublicKey({ publicKey: new Uint8Array(length).fill(5), alg: 'EdDSA' })
  expect(oddKey(40).length).toBeLessThanOrEqual(64)
  expect(oddKey(48).length).toBeGreaterThan(64)
  const peerAdd = (memberDID: string, parents: Array<string> = [epoch0], key = d4.key) =>
    createAdd({ ...base, parents, seed, profile, member: { did: memberDID, key, lease: LEASE } })
  const peerLong = await peerAdd(peer4)
  const peerShort = await peerAdd(peer4Short)
  const peerTwoKeys = await peerAdd(peerOf([d4.key, oddKey(40)]))
  const peerLongSecond = await peerAdd(peerOf([d4.key, oddKey(48)]))
  const asKey = await peerAdd(`did:key:${d4.key}`)
  const aliasAfter = await peerAdd(peer4, [digestOf(asKey.event)])
  cases.push(
    await epochCase(
      'peer members: short form and a readable second key are refused, an over-long second key is skipped',
      {
        did,
        chain: [icp],
        events: [peerShort, peerTwoKeys, peerLongSecond],
      },
    ),
  )
  cases.push(
    await epochCase('peer members: one key admitted concurrently as did:key and peer', {
      did,
      chain: [icp],
      events: [asKey, peerLong],
    }),
  )
  cases.push(
    await epochCase('peer members: one key admitted as peer after did:key is refused', {
      did,
      chain: [icp],
      events: [asKey, aliasAfter],
    }),
  )
  cases.push(
    await epochCase('peer members: long form applies alone', {
      did,
      chain: [icp],
      events: [peerLong],
    }),
  )
  const peerLog = { chain: [icp], events: [peerLong] }
  const peerAddDigest = digestOf(peerLong.event)
  for (const [name, call] of [
    [
      'resolveMember: peer member by its long form',
      { method: 'resolveMember', member: { did: peer4, add: peerAddDigest, gen: 0 } },
    ],
    [
      'resolveMember: peer member by its short form',
      { method: 'resolveMember', member: { did: peer4Short, add: peerAddDigest, gen: 0 } },
    ],
    [
      'resolveMember: peer member asked as its did:key',
      { method: 'resolveMember', member: { did: `did:key:${d4.key}`, add: peerAddDigest, gen: 0 } },
    ],
    [
      'resolveMemberHistoric: peer member by its short form',
      {
        method: 'resolveMemberHistoric',
        member: { did: peer4Short, add: peerAddDigest, gen: 0 },
      },
    ],
  ] as Array<[string, ResolveCall]>) {
    cases.push(await resolveCase(name, { did, logs: logs(peerLog), call }))
  }
  cases.push(
    await resolveCase('resolveDenySet: a long-form peer denial adds its short form', {
      did,
      logs: logs({
        chain: [icp],
        events: [await createRevoke({ ...base, parents: [epoch0], signer: root, target: peer4 })],
      }),
      call: { method: 'resolveDenySet' },
    }),
  )
  const peerSnapshot = (memberDID: string) =>
    signed(
      json({
        ...rot1.event,
        m: [{ did: memberDID, key: d4.key, add: peerAddDigest, lease: LEASE }],
      }),
      [k01.privateKey],
    )
  cases.push(
    await foldCase('chain: snapshot member as a long-form peer', did, {
      chain: [icp, await peerSnapshot(peer4)],
      events: [],
    }),
  )
  cases.push(
    await foldCase('chain: snapshot member as a short-form peer', did, {
      chain: [icp, await peerSnapshot(peer4Short)],
      events: [],
    }),
  )

  for (const [label, target] of [
    ['k', keyTarget(icp.event.k[0] as string)],
    ['ka', keyTarget(icp.event.ka[0] as string)],
    ['n', `#${icp.event.n[0]}`],
    ['r', `#${icp.event.r}`],
  ]) {
    for (const [signerName, signer, parents, before] of [
      ['root', root, [epoch0], []],
      ['member', asD1, [a1], [add1]],
    ] as const) {
      const attempt = await createRevoke({
        ...base,
        signer,
        parents: [...parents],
        target: target as string,
      })
      const entry = await epochCase(`epoch: ${signerName} cannot deny current root ${label}`, {
        did,
        chain: [icp],
        events: [...before, attempt],
      })
      cases.push(entry)
    }
  }
  for (const [label, target] of [
    ['k', keyTarget(rot1.event.k[0] as string)],
    ['ka', keyTarget(rot1.event.ka[0] as string)],
    ['n', `#${rot1.event.n[0]}`],
    ['r', `#${icp.event.r}`],
    ['malformed', `#${icp.event.k[0]}`],
  ]) {
    cases.push(
      await foldCase(`chain: snapshot refuses denial of ${label}`, did, {
        chain: [icp, await signed(json({ ...rot1.event, d: [target] }), [k01.privateKey])],
        events: [],
      }),
    )
  }
  for (const target of ['#', '#zSomeRetiredKey', `#${icp.event.k[0]}`]) {
    const invalid = await signed(json({ ...revokeRootKey.event, x: target }), [
      rootKey(0, 0).privateKey,
    ])
    cases.push(
      await epochCase(`epoch: malformed key denial ${target}`, {
        did,
        chain: [icp],
        events: [invalid],
      }),
    )
  }
  cases.push(
    await resolveCase('resolve: refuses a kid carrying the full current key', {
      did,
      logs: { [did]: { chain: [icp], events: [] } },
      call: { method: 'resolve', header: { kid: `#${icp.event.k[0]}` } },
    }),
  )
  const deniedNextAttempt = await createRevoke({
    ...base,
    signer: asD1,
    parents: [a1],
    target: `#${icp.event.n[0]}`,
  })
  const checkpoint = await createRotate({
    seed,
    profile,
    did,
    state: head0.head,
    prior: icp.event,
    snapshot: { members: [{ did: d1.did, key: d1.key, add: a1, lease: LEASE }], deny: [] },
  })
  const first = { did: d1.did, key: d1.key, add: a1, lease: LEASE }
  const reference = { ...first, did: normalizeDID(first.did) }
  const later = await signed(
    json({ ...rot2.event, p: digestOf(checkpoint.event), m: [reference], d: [] }),
    [rootKey(0, 2).privateKey],
  )
  const dropped = await signed(
    json({ ...rot2.event, p: digestOf(checkpoint.event), m: [], d: [] }),
    [rootKey(0, 2).privateKey],
  )
  const prefix = await foldLog({ did, input: { chain: [icp, checkpoint, dropped], events: [] } })
  if (!prefix.ok) throw new Error(prefix.reason)
  const logical = { members: [first], deny: [] }
  const returned = await createRotate({
    seed,
    profile,
    did,
    state: prefix.head,
    prior: dropped.event,
    snapshot: logical,
  })
  const fresh = await createReset({ seed, profile, gen: 1, snapshot: logical })
  const removed = await createRotate({
    seed,
    profile,
    did,
    state: head0.head,
    prior: icp.event,
    snapshot: { members: [], removed: [first], deny: [] },
  })
  const shared = await createRotate({
    seed,
    profile,
    did,
    state: head0.head,
    prior: icp.event,
    snapshot: { ...logical, removed: [{ ...first, add: 'old' }] },
  })
  const repeated = async (key: string) => {
    return await signed(json({ ...later.event, m: [{ ...first, key }] }), [
      rootKey(0, 2).privateKey,
    ])
  }
  const wrongHash = first.did.replace(reference.did, normalizeDID(d2.did))
  const common = { did: d2.did, key: d2.key, add: digestOf('common'), lease: LEASE }
  const commonShort = { ...common, did: normalizeDID(common.did) }
  const sibling = async (includeExtra: boolean) => {
    return await createRotate({
      seed,
      profile,
      did,
      state: head0.head,
      prior: icp.event,
      snapshot: { members: includeExtra ? [first, common] : [common], deny: [] },
    })
  }
  const both = await sibling(true)
  const alone = await sibling(false)
  const extend = async (prior: SignedEvent, includeExtra: boolean) => {
    const m = includeExtra ? [reference, commonShort] : [commonShort]
    return await signed(json({ ...later.event, p: digestOf(prior.event), m }), [
      rootKey(0, 2).privateKey,
    ])
  }
  const admitsLater = await signed(
    json({ ...later.event, p: digestOf(alone.event), m: [first, commonShort] }),
    [rootKey(0, 2).privateKey],
  )
  const documentCases: Array<[string, Array<SignedEvent>]> = [
    ['first carried by a later rotation', [alone, admitsLater]],
    ['sibling with extra member', [both, await extend(both, true)]],
    ['sibling without extra member', [alone, await extend(alone, false)]],
    ['short DID from sibling', [alone, await extend(alone, true)]],
    ['later short DID', [checkpoint, later]],
    ['drop and return', [checkpoint, dropped, returned]],
    [
      'removed first',
      [
        removed,
        await signed(
          json({ ...rot2.event, p: digestOf(removed.event), m: [], u: [reference], d: [] }),
          [rootKey(0, 2).privateKey],
        ),
      ],
    ],
    ['shared by live and removed', [shared]],
    ['reset after short DID', [checkpoint, later, fresh]],
    ['missing', [await signed(json({ ...checkpoint.event, m: [reference] }), [k01.privateKey])]],
    ['repeated', [checkpoint, await repeated(first.key)]],
    ['repeated before wrong pin', [checkpoint, await repeated(d2.key)]],
    [
      'wrong hash',
      [
        await signed(json({ ...checkpoint.event, m: [{ ...first, did: wrongHash }] }), [
          k01.privateKey,
        ]),
      ],
    ],
    [
      'wrong pin after resolution',
      [
        checkpoint,
        await signed(json({ ...later.event, m: [{ ...reference, key: d2.key }] }), [
          rootKey(0, 2).privateKey,
        ]),
      ],
    ],
  ]
  for (const [label, rotations] of documentCases) {
    cases.push(
      await foldCase(`documents: ${label}`, did, { chain: [icp, ...rotations], events: [] }),
    )
  }
  const advanced = await foldLog({
    did,
    input: { chain: [icp, checkpoint], events: [add1, deniedNextAttempt] },
  })
  if (!advanced.ok) throw new Error(advanced.reason)
  const removedAfterAttempt = await createRemove({
    did,
    head: advanced.head,
    signer: root,
    parents: [advanced.head.epoch],
    add: a1,
  })
  cases.push(
    await foldCase('fold: owner rotates and removes member after rejected next-key denial', did, {
      chain: [icp, checkpoint],
      events: [add1, deniedNextAttempt, removedAfterAttempt],
    }),
  )
  const legacy = JSON.parse(
    readFileSync(new URL('./fixtures/step-3-controller.json', import.meta.url), 'utf8'),
  )
  cases.push(
    await foldCase('hybrid: refuses legacy Ed25519 controller log', legacy.did, legacy.log),
  )
  const rootPrivate = rootKey(0, 0).privateKey
  for (const field of ['k', 'n', 'kt', 'nt', 'sigs'] as const) {
    const event = { ...icp.event }
    if (field === 'k' || field === 'n') event[field] = [...event[field], ...event[field]]
    if (field === 'kt' || field === 'nt') event[field] = 2
    const malformed = await signed(event, [rootPrivate])
    if (field === 'sigs') malformed.sigs.push(...malformed.sigs)
    cases.push(
      await foldCase(`hybrid: refuses duplicate or threshold ${field}`, didFromInception(event), {
        chain: [malformed],
        events: [],
      }),
    )
  }
  const classicalPrivate = new Uint8Array(32).fill(73)
  const classicalKey = encodePublicKey({
    alg: 'EdDSA',
    publicKey: ed25519.getPublicKey(classicalPrivate),
  })
  const classicalInception = { ...icp.event, k: [classicalKey] }
  cases.push(
    await foldCase('hybrid: refuses Ed25519 current key', didFromInception(classicalInception), {
      chain: [await signed(classicalInception, [classicalPrivate])],
      events: [],
    }),
  )
  const committedClassical = {
    ...icp.event,
    n: [digestOf(classicalKey)],
    r: digestOf(classicalKey),
  }
  const classicalDID = didFromInception(committedClassical)
  const committedSigned = await signed(committedClassical, [rootPrivate])
  const next = await createRotate({ seed, profile, did, prior: icp.event, snapshot: empty })
  const classicalRotate = {
    ...next.event,
    i: classicalDID,
    p: digestOf(committedClassical),
    k: [classicalKey],
  }
  cases.push(
    await foldCase('hybrid: refuses revealed Ed25519 next key', classicalDID, {
      chain: [committedSigned, await signed(classicalRotate, [classicalPrivate])],
      events: [],
    }),
  )
  const freshReset = await createReset({ seed, profile, gen: 1 })
  const classicalResetEvent = {
    ...freshReset.event,
    i: classicalDID,
    p: digestOf(committedClassical),
  }
  const classicalReset = {
    ...(await signed(classicalResetEvent, [classicalPrivate])),
    recoveryKey: classicalKey,
  }
  cases.push(
    await foldCase('hybrid: refuses revealed Ed25519 recovery key', classicalDID, {
      chain: [committedSigned, classicalReset],
      events: [],
    }),
  )
  const resetWithClassicalCurrent = { ...freshReset.event, k: [classicalKey] }
  const recoveryPrivate = deriveKeyPair({
    seed,
    path: recoveryPath(profile),
    alg: 'ML-DSA-65-Ed25519',
  }).privateKey
  cases.push(
    await foldCase('hybrid: refuses Ed25519 current key on a composite recovery reset', did, {
      chain: [
        icp,
        {
          ...(await signed(resetWithClassicalCurrent, [recoveryPrivate])),
          recoveryKey: freshReset.recoveryKey,
        },
      ],
      events: [],
    }),
  )
  const duplicatedEpoch = { ...add1, sigs: [...add1.sigs, ...add1.sigs] }
  cases.push(
    await foldCase('hybrid: refuses duplicate root epoch signatures', did, {
      chain: [icp],
      events: [duplicatedEpoch],
    }),
  )
  expect(cases.length).toBeGreaterThan(60)
  return cases
}

const TIMEOUT = 60_000

test(
  'golden: controller fold and did:kokuin resolution',
  async () => {
    checkGolden(file, await controllerCases())
  },
  TIMEOUT,
)

test.skipIf(process.env.UPDATE_GOLDEN === '1')(
  'golden: verification does not write the vector file',
  async () => {
    const before = { content: readFileSync(file, 'utf8'), mtime: statSync(file).mtimeMs }
    checkGolden(file, await controllerCases())
    expect(readFileSync(file, 'utf8')).toBe(before.content)
    expect(statSync(file).mtimeMs).toBe(before.mtime)
  },
  TIMEOUT,
)

test('golden: error reasons', () => {
  const path = new URL('./golden/error-reasons.json', import.meta.url)
  const reasons = Object.fromEntries(
    Object.keys(ControllerErrors.definitions).map((reason) => [
      reason,
      ControllerErrors.params(reason as keyof typeof ControllerErrors.definitions).code,
    ]),
  )
  if (process.env.UPDATE_GOLDEN === '1') writeGoldenJSON(path, reasons)
  expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(reasons)
})
