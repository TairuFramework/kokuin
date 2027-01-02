import {
  type ControllerLog,
  createAdd,
  createControllerResolver,
  createInception,
  createRemove,
  createRenew,
  createReset,
  createRevoke,
  didFromInception,
  digestOf,
  type EpochEvent,
  type EpochSigner,
  foldLog,
  type KeyState,
  keyTarget,
  type SignedEvent,
} from '@kokuin/controller'
import type { DIDString } from '@kokuin/token'
import {
  createInMemoryDIDCache,
  createSigningIdentity,
  createSigningIdentityForDID,
  type DIDMethodResolver,
  decodePeer4,
  encodePeer4,
  encodePublicKey,
  getPeer4ShortForm,
  type MethodRegistry,
  type SigningIdentity,
  stringifyToken,
  verifyToken,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import {
  AUDIENCE_REVOKED,
  type CapabilityPayload,
  checkCapability,
  checkDelegationChain,
  createCapability,
  DEFAULT_MEMBER_GRANT_LIFETIME,
  type DelegationChainOptions,
  MEMBER_GRANT_KEY_MISMATCH,
  MEMBER_GRANT_NO_IAT,
  MEMBER_GRANT_NO_RESOLVER,
  MEMBER_GRANT_NOT_MEMBER,
  MEMBER_GRANT_PAST_LEASE,
  MEMBER_GRANT_TOO_LONG,
} from '../src/index.js'
import { authorityIdentity } from './authority-fixture.js'
import { multiKeyDocument } from './multi-key-fixture.js'

const seed = new Uint8Array(32).fill(71)
const profile = 0
const icp = await createInception({ seed, profile })
const did = didFromInception(icp.event)
const root: EpochSigner = { root: { seed, profile } }

const T = 1_800_000_000
const LEASE = T + 30 * 86_400

async function headOf(log: ControllerLog): Promise<KeyState> {
  const result = await foldLog({ did, input: log })
  if (!result.ok) {
    throw new Error(`fixture does not fold: ${result.reason}`)
  }
  return result.head
}

const head = await headOf({ chain: [icp], events: [] })

type Member = { signer: SigningIdentity; key: string; did: string }

function asDID(value: string): DIDString {
  if (!/^did:[^:]+:./.test(value)) {
    throw new Error(`not a DID: ${value}`)
  }
  return value as DIDString
}

function peerDID(key: string): string {
  const doc = multiKeyDocument()
  const method = doc.verificationMethod[0]
  if (method == null) throw new Error('Missing write key')
  method.publicKeyMultibase = key
  return encodePeer4(doc).longForm
}

function memberOf(fill: number): Member {
  const privateKey = new Uint8Array(32).fill(fill)
  const plain = createSigningIdentity({ privateKey })
  const key = encodePublicKey({ publicKey: plain.publicKey, alg: 'EdDSA' })
  const signer = authorityIdentity({ privateKey })
  return { signer, key, did: signer.id }
}

const digest = (signed: SignedEvent<EpochEvent>): string => digestOf(signed.event)

async function addOf(member: Member, lease = LEASE): Promise<SignedEvent<EpochEvent>> {
  return await createAdd({
    seed,
    profile,
    did,
    head,
    parents: [head.epoch],
    member: { did: member.did, key: member.key, lease },
  })
}

const m = memberOf(51)
const added = await addOf(m)
const add = digest(added)
const peer = memberOf(52)
const peerAdded = await addOf(peer)
const peerAdd = digest(peerAdded)
const base: ControllerLog = { chain: [icp], events: [added, peerAdded] }

const edge = authorityIdentity({ privateKey: new Uint8Array(32).fill(61) })
const third = authorityIdentity({ privateKey: new Uint8Array(32).fill(62) })
const stranger = memberOf(63)

function serving(log: ControllerLog): { options: DelegationChainOptions; loads: () => number } {
  let count = 0
  const resolver = createControllerResolver({
    loadLog: async (asked) => {
      if (asked !== did) {
        return undefined
      }
      count++
      return log
    },
  })
  return { options: { atTime: T, methods: [resolver.frozen()] }, loads: () => count }
}

const options = (log: ControllerLog = base): DelegationChainOptions => serving(log).options

type Claims = Omit<Partial<CapabilityPayload>, 'mbr'> & { mbr?: unknown; [claim: string]: unknown }

function claims(overrides: Claims = {}): Claims {
  return {
    sub: did,
    aud: edge.id,
    act: 'write',
    res: 'doc/*',
    iat: T - 60,
    exp: T + 3600,
    mbr: { add, g: 0 },
    ...overrides,
  }
}

async function grantOf(signer: SigningIdentity, payload: Claims): Promise<string> {
  const defined = Object.fromEntries(Object.entries(payload).filter(([, v]) => v !== undefined))
  return stringifyToken(await signer.signToken({ payload: defined }))
}

const grant = async (overrides: Claims = {}, signer = m.signer) => {
  return grantOf(signer, claims(overrides))
}

async function payloadOf(raw: string): Promise<CapabilityPayload> {
  return (await verifyToken<CapabilityPayload>({ keyPurpose: 'authority', token: raw, atTime: T }))
    .payload
}

function rawPayloadOf(raw: string): CapabilityPayload {
  const [, body] = raw.split('.')
  return JSON.parse(Buffer.from(body ?? '', 'base64url').toString('utf8')) as CapabilityPayload
}

async function invocation(chain: Array<string>, holder = edge): Promise<CapabilityPayload> {
  const signed = await holder.signToken({ payload: { sub: did, cap: chain } })
  return signed.payload as unknown as CapabilityPayload
}

const permission = { act: 'write', res: 'doc/1' }

function quiet(check: Promise<void>): Promise<void> {
  check.catch(() => undefined)
  return check
}

async function bothPaths(
  raw: string,
  opts: () => DelegationChainOptions = () => options(),
): Promise<Array<Promise<void>>> {
  const direct = await payloadOf(raw)
  const invoked = await invocation([raw])
  return [
    quiet(checkCapability({ permission, payload: direct, ...opts() })),
    quiet(checkCapability({ permission, payload: invoked, ...opts() })),
  ]
}

describe('member-issued grants', () => {
  test('a member grant within its lease and 12 hours verifies, directly and as a chain root', async () => {
    for (const [member, mbr] of [
      [m, { add, g: 0 }],
      [peer, { add: peerAdd, g: 0 }],
    ] as const) {
      const raw = await grant({ mbr }, member.signer)
      for (const check of await bothPaths(raw)) {
        await expect(check).resolves.toBeUndefined()
      }
      await expect(
        checkDelegationChain({ payload: await payloadOf(raw), capabilities: [], ...options() }),
      ).resolves.toBe(undefined)
    }
    const longest = await grant({ iat: T - 60, exp: T - 60 + DEFAULT_MEMBER_GRANT_LIFETIME })
    for (const check of await bothPaths(longest)) {
      await expect(check).resolves.toBeUndefined()
    }
  })

  test('the presented grant must cover the request', async () => {
    const raw = await grant({ res: 'doc/2' })
    await expect(
      checkCapability({ permission, payload: await payloadOf(raw), ...options() }),
    ).rejects.toThrow('Invalid capability: permission not granted')
    await expect(
      checkCapability({ permission, payload: await invocation([raw]), ...options() }),
    ).rejects.toThrow('Invalid capability: permission mismatch')
  })

  test('a non-subject root without mbr is still refused as before', async () => {
    const raw = await grant({ mbr: undefined })
    await expect(
      checkCapability({ permission, payload: await payloadOf(raw), ...options() }),
    ).rejects.toThrow('Invalid payload: no capability')
    await expect(
      checkCapability({ permission, payload: await invocation([raw]), ...options() }),
    ).rejects.toThrow('Invalid capability: issuer should be subject')
  })

  test('a malformed mbr claim is refused', async () => {
    for (const mbr of [
      'member',
      { add: 1, g: 0 },
      { add: '', g: 0 },
      { add, g: -1 },
      { add, g: 0.5 },
      { add, g: '0' },
      { add },
      { add, g: 0, by: 'root' },
    ]) {
      for (const check of await bothPaths(await grant({ mbr }))) {
        await expect(check, JSON.stringify(mbr)).rejects.toThrow(
          `${MEMBER_GRANT_NOT_MEMBER}: malformed mbr claim`,
        )
      }
    }
    const [direct, chained] = await bothPaths(await grant({ mbr: null }))
    await expect(direct).rejects.toThrow('Invalid payload: no capability')
    await expect(chained).rejects.toThrow('Invalid capability: issuer should be subject')
  })

  test('a member grant past the issuer lease is refused', async () => {
    const at = (): DelegationChainOptions => ({ ...options(), atTime: LEASE - 3600 })
    const pastLease = await grant({ iat: LEASE - 3600, exp: LEASE + 1 })
    for (const check of await bothPaths(pastLease, at)) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_PAST_LEASE)
    }
    const onLease = await grant({ iat: LEASE - 3600, exp: LEASE })
    for (const check of await bothPaths(onLease, at)) {
      await expect(check).resolves.toBeUndefined()
    }
    for (const check of await bothPaths(await grant({ exp: undefined }))) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_PAST_LEASE)
    }
    const renewed: ControllerLog = {
      chain: [icp],
      events: [
        added,
        peerAdded,
        await createRenew({ signer: root, did, head, parents: [add], add, lease: LEASE + 3600 }),
      ],
    }
    for (const check of await bothPaths(pastLease, () => {
      return {
        ...options(renewed),
        atTime: LEASE - 3600,
      }
    })) {
      await expect(check).resolves.toBeUndefined()
    }
  })

  test('a member without an end can grant up to 31 days', async () => {
    const noEndLeaseSeconds = 253_402_300_799
    const member = await addOf(m, noEndLeaseSeconds)
    const log = { chain: [icp], events: [member] }
    const opts = () => ({ ...options(log), maxMemberGrantLifetime: 2_678_400 })
    const mbr = { add: digest(member), g: 0 }
    const allowed = await grant({ mbr, iat: T, exp: T + 2_678_400 })
    for (const check of await bothPaths(allowed, opts)) {
      await expect(check).resolves.toBeUndefined()
    }
    const tooLong = await grant({ mbr, iat: T, exp: T + 2_678_401 })
    for (const check of await bothPaths(tooLong, opts)) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_TOO_LONG)
    }
  })

  test('a member grant longer than 12 hours is refused, and the limit is configurable', async () => {
    const tooLong = await grant({ iat: T - 60, exp: T - 60 + DEFAULT_MEMBER_GRANT_LIFETIME + 1 })
    for (const check of await bothPaths(tooLong)) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_TOO_LONG)
    }
    const wider = () => ({ ...options(), maxMemberGrantLifetime: 86_400 })
    for (const check of await bothPaths(tooLong, wider)) {
      await expect(check).resolves.toBeUndefined()
    }
    const narrower = () => ({ ...options(), maxMemberGrantLifetime: 1800 })
    for (const check of await bothPaths(await grant(), narrower)) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_TOO_LONG)
    }
    for (const check of await bothPaths(await grant({ exp: T + 1740 }), narrower)) {
      await expect(check).resolves.toBeUndefined()
    }
  })

  test('a member grant with no iat, or iat in the future, is refused', async () => {
    for (const check of await bothPaths(await grant({ iat: undefined }))) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_NO_IAT)
    }
    const future = await grant({ iat: T + 60, exp: T + 3600 })
    await expect(
      checkCapability({ permission, payload: rawPayloadOf(future), ...options() }),
    ).rejects.toThrow('Invalid token: issued in the future')
    await expect(
      checkDelegationChain({ payload: rawPayloadOf(future), capabilities: [], ...options() }),
    ).rejects.toThrow('Invalid token: issued in the future')
    await expect(
      checkCapability({
        permission,
        payload: await invocation([future]),
        ...options(),
      }),
    ).rejects.toThrow('Invalid token: issued in the future')
  })

  test('a member grant is held to its own time claims', async () => {
    const cases: Array<[Claims, string]> = [
      [{ iat: T - 7200, exp: T - 60 }, 'Invalid token: expired'],
      [{ nbf: T + 60 }, 'Invalid token: not yet valid'],
    ]
    for (const [overrides, reason] of cases) {
      const raw = rawPayloadOf(await grant(overrides))
      await expect(
        checkCapability({ permission, payload: raw, ...options() }),
        reason,
      ).rejects.toThrow(reason)
      await expect(
        checkDelegationChain({ payload: raw, capabilities: [], ...options() }),
        reason,
      ).rejects.toThrow(reason)
    }
  })

  test('a grant from a removed member, a denied member, or a previous generation is refused', async () => {
    const removed = await createRemove({ signer: root, did, head, parents: [add], add })
    const revoke = async (target: string) => {
      return await createRevoke({ signer: root, did, head, parents: [add], target })
    }
    const cases: Array<[string, ControllerLog]> = [
      ['removed', { chain: [icp], events: [added, removed] }],
      ['denied by DID', { chain: [icp], events: [added, await revoke(m.did)] }],
      ['denied by key', { chain: [icp], events: [added, await revoke(keyTarget(m.key))] }],
      ['never added', { chain: [icp], events: [peerAdded] }],
      [
        'reset carrying the member',
        {
          chain: [
            icp,
            await createReset({
              seed,
              profile,
              gen: 1,
              snapshot: {
                members: [{ did: m.did, key: m.key, add, lease: LEASE }],
                deny: [],
              },
            }),
          ],
          events: [],
        },
      ],
    ]
    const raw = await grant()
    for (const [label, log] of cases) {
      for (const check of await bothPaths(raw, () => options(log))) {
        await expect(check, label).rejects.toThrow(MEMBER_GRANT_NOT_MEMBER)
      }
    }
    const carried = at(cases, 4)[1]
    for (const check of await bothPaths(await grant({ mbr: { add, g: 1 } }), () => {
      return options(carried)
    })) {
      await expect(check).resolves.toBeUndefined()
    }
    for (const mbr of [
      { add: peerAdd, g: 0 },
      { add, g: 1 },
    ]) {
      for (const check of await bothPaths(await grant({ mbr }))) {
        await expect(check, JSON.stringify(mbr)).rejects.toThrow(MEMBER_GRANT_NOT_MEMBER)
      }
    }
  })

  test('a grant is refused when the subject has no member resolver', async () => {
    const raw = await grant()
    const live = serving(base).options.methods?.[0]
    if (live == null) {
      throw new Error('no resolver')
    }
    const { resolveMember: _, ...withoutMembers } = live
    const registries: Array<[string, MethodRegistry | undefined]> = [
      ['no registry', undefined],
      ['no resolver for the method', []],
      ['a resolver with no resolveMember', [withoutMembers as DIDMethodResolver]],
    ]
    for (const [label, methods] of registries) {
      await expect(
        checkCapability({
          permission,
          payload: await payloadOf(raw),
          atTime: T,
          methods,
        }),
        label,
      ).rejects.toThrow(MEMBER_GRANT_NO_RESOLVER)
    }
  })

  test('a grant signed by a did:peer:4 that is not the pinned key is refused', async () => {
    const mbr = { add: peerAdd, g: 0 }
    const attacker = memberOf(64)
    const attackerLong = peerDID(attacker.key)
    const forged = `${getPeer4ShortForm(peer.did)}${attackerLong.slice(getPeer4ShortForm(attackerLong).length)}`
    const { options: forgedOptions } = serving(base)
    await expect(
      forgedOptions.methods?.[0]?.resolveMember?.({
        subject: did,
        member: {
          did: forged,
          add: peerAdd,
          gen: 0,
        },
      }),
    ).resolves.toMatchObject({ lease: LEASE })
    const forgery = await grantOf(
      createSigningIdentityForDID({
        alg: 'EdDSA',
        publicKey: ed25519.getPublicKey(new Uint8Array(32).fill(64)),
        id: asDID(forged),
        privateKey: new Uint8Array(32).fill(64),
      }),
      claims({ mbr }),
    )
    await expect(
      checkCapability({ permission, payload: rawPayloadOf(forgery), ...options() }),
    ).rejects.toThrow(MEMBER_GRANT_KEY_MISMATCH)
    await expect(
      checkDelegationChain({ payload: rawPayloadOf(forgery), capabilities: [], ...options() }),
    ).rejects.toThrow(MEMBER_GRANT_KEY_MISMATCH)
    await expect(
      checkCapability({
        permission,
        payload: await invocation([forgery]),
        ...options(),
      }),
    ).rejects.toThrow('did:peer:4 hash mismatch')

    const short = getPeer4ShortForm(peer.did)
    const peerAuthority = authorityIdentity({ privateKey: new Uint8Array(32).fill(52) })
    const shortGrant = await grantOf(
      createSigningIdentityForDID({
        alg: peerAuthority.alg,
        publicKey: peerAuthority.publicKey,
        id: asDID(short),
        privateKey: peerAuthority.privateKey,
      }),
      claims({ mbr }),
    )
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm: short, doc: decodePeer4({ longForm: peer.did }).doc })
    const shortInvocation = await invocation([shortGrant])
    for (const check of [
      quiet(
        checkCapability({
          permission,
          payload: rawPayloadOf(shortGrant),
          ...options(),
          cache,
        }),
      ),
      quiet(
        checkCapability({
          permission,
          payload: shortInvocation,
          ...options(),
          cache,
        }),
      ),
    ]) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_KEY_MISMATCH)
    }
    for (const check of await bothPaths(await grant({ mbr }, peer.signer))) {
      await expect(check).resolves.toBeUndefined()
    }

    const impostor = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(new Uint8Array(32).fill(64)),
      id: asDID(m.did),
      privateKey: new Uint8Array(32).fill(64),
    })
    await expect(
      checkCapability({
        permission,
        payload: await invocation([await grant({}, impostor)]),
        ...options(),
      }),
    ).rejects.toThrow('header algorithm does not match issuer key')
    for (const check of await bothPaths(await grant({}, stranger.signer))) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_NOT_MEMBER)
    }
  })

  test('the key check does not lean on the resolver comparing DIDs', async () => {
    const live = serving(base).options.methods?.[0]
    if (live?.resolveMember == null) {
      throw new Error('no member resolver')
    }
    const { resolveMember } = live
    const careless: DIDMethodResolver = {
      ...live,
      resolveMember: ({ subject, member: query }) =>
        resolveMember({ subject, member: { ...query, did: m.did } }),
    }
    const lax = (): DelegationChainOptions => ({ atTime: T, methods: [careless] })
    for (const check of await bothPaths(await grant({}, stranger.signer), lax)) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_KEY_MISMATCH)
    }
    for (const check of await bothPaths(await grant(), lax)) {
      await expect(check).resolves.toBeUndefined()
    }
  })

  test('a grant whose audience the controller denied is refused', async () => {
    const denied: ControllerLog = {
      chain: [icp],
      events: [
        added,
        await createRevoke({ signer: root, did, head, parents: [add], target: edge.id }),
      ],
    }
    for (const check of await bothPaths(await grant(), () => options(denied))) {
      await expect(check).rejects.toThrow(AUDIENCE_REVOKED)
    }
  })

  test('an edge holder may delegate a member grant further under the existing chain rules', async () => {
    const parent = await grant()
    const delegate = async (payload: {
      act?: string | Array<string>
      res?: string
      exp?: number
    }): Promise<string> => {
      const child = await createCapability({
        signer: edge,
        payload: { sub: did, aud: third.id, act: 'write', res: 'doc/1', exp: T + 1800, ...payload },
        header: undefined,
        parentCapability: parent,
        methods: options().methods,
      })
      return stringifyToken(child)
    }
    const child = await delegate({})
    const { options: once, loads } = serving(base)
    await expect(
      checkCapability({
        permission,
        payload: await invocation([child, parent], third),
        ...once,
      }),
    ).resolves.toBeUndefined()
    expect(loads()).toBe(1)

    await expect(delegate({ act: ['write', 'admin'] })).rejects.toThrow(
      'Invalid capability: delegated permission exceeds parent capability',
    )
    await expect(delegate({ exp: T + 7200 })).rejects.toThrow(
      'Invalid capability: child expiry exceeds parent capability',
    )
    const signedChild = async (overrides: Claims): Promise<string> => {
      return grantOf(edge, {
        sub: did,
        aud: third.id,
        act: 'write',
        res: 'doc/1',
        exp: T + 1800,
        ...overrides,
      })
    }
    const wider = await signedChild({ act: ['write', 'admin'] })
    await expect(
      checkCapability({
        permission,
        payload: await invocation([wider, parent], third),
        ...options(),
      }),
    ).rejects.toThrow('Invalid capability: permission mismatch')
    const outliving = await signedChild({ exp: T + 7200 })
    await expect(
      checkCapability({
        permission,
        payload: await invocation([outliving, parent], third),
        ...options(),
      }),
    ).rejects.toThrow('Invalid capability: child expiry exceeds parent capability')
    await expect(
      checkCapability({
        permission,
        payload: await invocation([await signedChild({}), parent], third),
        ...options(),
      }),
    ).resolves.toBeUndefined()

    for (const target of [edge.id, third.id]) {
      const log: ControllerLog = {
        chain: [icp],
        events: [added, await createRevoke({ signer: root, did, head, parents: [add], target })],
      }
      await expect(
        checkCapability({
          permission,
          payload: await invocation([child, parent], third),
          ...options(log),
        }),
        target,
      ).rejects.toThrow(AUDIENCE_REVOKED)
    }

    const usurped = await grantOf(edge, claims({ aud: third.id }))
    const usurpedPayload = await payloadOf(usurped)
    const usurpedInvocation = await invocation([usurped], third)
    for (const check of [
      quiet(checkCapability({ permission, payload: usurpedPayload, ...options() })),
      quiet(checkCapability({ permission, payload: usurpedInvocation, ...options() })),
    ]) {
      await expect(check).rejects.toThrow(MEMBER_GRANT_NOT_MEMBER)
    }
  })

  test('createCapability mints a member root with mbr, exp and iat', async () => {
    const payload = {
      sub: did,
      aud: edge.id,
      act: 'write',
      res: 'doc/*',
      iat: T - 60,
      exp: T + 3600,
    }
    const minted = await createCapability({
      signer: m.signer,
      payload,
      header: undefined,
      member: { add, g: 0 },
    })
    expect(minted.payload).toMatchObject({ iss: m.did, mbr: { add, g: 0 }, iat: T - 60 })
    for (const check of await bothPaths(stringifyToken(minted))) {
      await expect(check).resolves.toBeUndefined()
    }
    for (const missing of ['exp', 'iat'] as const) {
      const { [missing]: _, ...partial } = payload
      await expect(
        createCapability({
          signer: m.signer,
          payload: partial,
          header: undefined,
          member: { add, g: 0 },
        }),
        missing,
      ).rejects.toThrow('Invalid capability: a member grant requires exp and iat')
    }
    for (const member of [
      { add, g: -1 },
      { add, g: 0, by: 'root' },
    ]) {
      await expect(
        createCapability({
          signer: m.signer,
          payload,
          header: undefined,
          member,
        }),
        JSON.stringify(member),
      ).rejects.toThrow('Invalid capability: malformed mbr claim')
    }
    await expect(
      createCapability({
        signer: m.signer,
        payload: { ...payload, exp: T - 120 },
        header: undefined,
        member: { add, g: 0 },
      }),
    ).rejects.toThrow('Invalid capability: a member grant expires before it is issued')
    await expect(createCapability({ signer: m.signer, payload })).rejects.toThrow(
      'parentCapability required',
    )
  })
})

function at<TValue>(items: ReadonlyArray<TValue>, i: number): TValue {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}
