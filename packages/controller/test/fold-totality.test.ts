import { describe, expect, test } from 'vitest'

import {
  canonicalBytes,
  digestOf,
  isCanonicalizable,
  MAX_CANONICAL_DEPTH,
  withinCanonicalDepth,
} from '../src/canonical.js'
import { authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type EventCommon,
  type InceptionEvent,
  type RotateEvent,
  type SignedEvent,
  signEvent,
  verifyReset,
  verifyRotate,
  verifySignatures,
} from '../src/events.js'
import { type FoldResult, foldLog } from '../src/fold.js'
import { encodeKey } from '../src/keys.js'
import { resolveBranches } from '../src/supersede.js'

// A log arrives from a network peer or an untrusted store, so every shape below is reachable from
// ordinary parsed JSON. `foldLog` documents itself as total — every rejection a returned reason, never a
// throw — and `resolveBranches` filters branches by folding them, so a
// throw here is a denial of service on duplicity detection for every well-formed branch too.

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(23)
const target = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
const other = 'did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG'

const icp = await createInception({ seed, profile: 0 })
const did = didFromInception(icp.event)
const rot = await createRotate({
  seed,
  profile: 0,
  did,
  prior: icp.event,
  snapshot: { members: [], deny: [] },
})
const reset = await createReset({ seed, profile: 0, gen: 1 })
// A chain `rev` as an older log carries one, signed by the inception key. The chain no longer has the
// type, so it reaches the unknown-type path; it is here as a well-formed envelope around a body the
// fold does not understand.
const revokeBody = {
  v: 1,
  t: 'rev',
  i: did,
  g: 0,
  s: 1,
  p: digestOf(icp.event),
  crit: true,
  x: target,
}
const revoke = {
  event: revokeBody,
  sigs: await signEvent(
    revokeBody as unknown as EventCommon,
    [
      deriveKeyPair({ seed, path: authorityPath({ profile: 0, gen: 0, seq: 0 }), alg: 'EdDSA' })
        .privateKey,
    ].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
  ),
} as unknown as SignedEvent

/** A rotate off the inception whose snapshot denies `deny`: two with different `deny` are a fork. */
async function settled(deny: Array<string>): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny },
  })
}

/** A copy of `signed` with one member of its event removed — a field a peer simply did not send. */
function withoutEventMember(signed: SignedEvent, member: string): unknown {
  const event = { ...(signed.event as unknown as Record<string, unknown>) }
  delete event[member]
  return { ...signed, event }
}

/** A copy of `signed` with one member of its event replaced by a value of the wrong type. */
function withEventMember(signed: SignedEvent, member: string, value: unknown): unknown {
  return { ...signed, event: { ...signed.event, [member]: value } }
}

/**
 * Every malformed log the fold must answer with a reason. The whole {@link FoldResult} is asserted,
 * not just `ok: false`: a guard that fails the log for the wrong reason — or at the wrong index —
 * is a guard that will move the moment someone reorders the checks.
 */
const malformed: Array<[string, Array<unknown>, FoldResult]> = [
  ['a null entry', [icp, null], { ok: false, reason: 'malformed event', index: 1 }],
  [
    'an entry that is not an object',
    [icp, 'rot'],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  ['an entry carrying no `event`', [icp, {}], { ok: false, reason: 'malformed event', index: 1 }],
  [
    'an entry whose `event` is not an object',
    [icp, { event: 'rot', sigs: [] }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'an entry carrying no `sigs`',
    [icp, { event: rot.event }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'an entry whose `sigs` holds something that is not a string',
    [icp, { event: rot.event, sigs: [42] }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'a chain revoke carrying no `sigs`',
    [icp, { event: revoke.event }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'a rotate whose `k` is absent',
    [icp, withoutEventMember(rot, 'k')],
    { ok: false, reason: 'invalid rotate', index: 1 },
  ],
  [
    'a rotate whose `k` is not an array',
    [icp, withEventMember(rot, 'k', 'zNotAnArray')],
    { ok: false, reason: 'invalid rotate', index: 1 },
  ],
  [
    'a rotate whose `ka` is absent',
    [icp, withoutEventMember(rot, 'ka')],
    { ok: false, reason: 'invalid rotate', index: 1 },
  ],
  [
    'a reset whose `ka` is absent',
    [icp, withoutEventMember(reset, 'ka')],
    { ok: false, reason: 'invalid reset', index: 1 },
  ],
  [
    'a reset whose `k` is absent',
    [icp, withoutEventMember(reset, 'k')],
    { ok: false, reason: 'invalid reset', index: 1 },
  ],
  // The envelope's third member, on an otherwise perfectly valid reset. Deleting `recoveryKey`
  // proves nothing about the guard — an absent one is already `invalid reset` — so these two carry
  // a *present* value of the wrong type, which only the envelope guard can tell apart from a
  // recovery key that does not match the commitment.
  [
    'a reset whose `recoveryKey` is a number',
    [icp, { ...reset, recoveryKey: 42 }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'a reset whose `recoveryKey` is null',
    [icp, { ...reset, recoveryKey: null }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  ['an inception that is null', [null], { ok: false, reason: 'malformed event', index: 0 }],
  ['an inception carrying no `event`', [{}], { ok: false, reason: 'malformed event', index: 0 }],
  [
    'an inception carrying no `sigs`',
    [{ event: icp.event }],
    { ok: false, reason: 'malformed event', index: 0 },
  ],
  [
    'an inception whose `k` is absent',
    [withoutEventMember(icp, 'k')],
    { ok: false, reason: 'invalid inception', index: 0 },
  ],
  [
    'an inception whose `ka` is absent',
    [withoutEventMember(icp, 'ka')],
    { ok: false, reason: 'invalid inception', index: 0 },
  ],
  // --- envelopes that are the wrong *kind* of object ------------------------------------------
  [
    'an entry that is a nested array',
    [icp, [rot]],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'an inception that is a nested array',
    [[icp]],
    { ok: false, reason: 'malformed event', index: 0 },
  ],
  [
    'a log with an empty slot',
    [icp, undefined],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    'an entry whose `sigs` is an array-like object',
    [icp, { event: rot.event, sigs: { 0: 'x', length: 1 } }],
    { ok: false, reason: 'malformed event', index: 1 },
  ],
  [
    // `typeof [] === 'object'`, so the envelope guard admits it and the controller-name check is
    // what stops it. Total either way; recorded because the guard that catches it is not the one
    // that appears to — and it is the only row that reaches that check with a hostile value.
    'an entry whose `event` is an array',
    [icp, { event: [], sigs: [] }],
    { ok: false, reason: 'event names a different controller', index: 1 },
  ],
  // --- well-formed envelope, hostile body ------------------------------------------------------
  [
    'a rotate whose `g` is an object',
    [icp, { event: { ...rot.event, g: {} }, sigs: rot.sigs }],
    { ok: false, reason: 'sequence gap', index: 1 },
  ],
  [
    'a rotate whose `g` is a fractional generation bump',
    [icp, { event: { ...rot.event, g: 0.5, s: 0 }, sigs: rot.sigs }],
    { ok: false, reason: 'invalid reset', index: 1 },
  ],
  [
    'a rotate whose `g` is the string "1"',
    [icp, { event: { ...rot.event, g: '1', s: 0 }, sigs: rot.sigs }],
    { ok: false, reason: 'invalid reset', index: 1 },
  ],
  [
    'a rotate whose `s` is an object',
    [icp, { event: { ...rot.event, s: {} }, sigs: rot.sigs }],
    { ok: false, reason: 'sequence gap', index: 1 },
  ],
  [
    'an event whose `t` is an object',
    [icp, { event: { ...revoke.event, t: { evil: true } }, sigs: revoke.sigs }],
    { ok: false, reason: 'unknown critical event type: [object Object]', index: 1 },
  ],
  [
    'an event whose `t` is an array and `crit` is a truthy string',
    [icp, { event: { ...revoke.event, t: ['rev'], crit: 'no' }, sigs: revoke.sigs }],
    { ok: false, reason: 'unknown critical event type: rev', index: 1 },
  ],
]

describe('foldLog() is total', () => {
  for (const [name, log, expected] of malformed) {
    test(`answers ${name} with a reason`, async () => {
      expect(
        await foldLog({ did, input: { chain: log as Array<SignedEvent>, events: [] } }),
      ).toEqual(expected)
    })
  }

  test('answers a log that is not an array with a reason', async () => {
    expect(
      await foldLog({
        did,
        input: { chain: undefined as unknown as Array<SignedEvent>, events: [] },
      }),
    ).toEqual({
      ok: false,
      reason: 'malformed log',
      index: 0,
    })
  })
})

describe('the exported verifiers are total', () => {
  test('verifySignatures answers non-array `sigs` and `keys` with false', async () => {
    expect(
      await verifySignatures({
        event: rot.event,
        sigs: undefined as unknown as Array<string>,
        keys: rot.event.k,
      }),
    ).toBe(false)
    expect(
      await verifySignatures({
        event: rot.event,
        sigs: rot.sigs,
        keys: undefined as unknown as Array<string>,
      }),
    ).toBe(false)
    // Control: the same call with both arrays present verifies.
    expect(await verifySignatures({ event: rot.event, sigs: rot.sigs, keys: rot.event.k })).toBe(
      true,
    )
  })

  test('verifyReset answers a non-array `sigs` with false', async () => {
    // The one exported verifier that reads `sigs` before handing it to `verifySignatures`.
    expect(
      await verifyReset({
        signed: { event: reset.event } as unknown as never,
        inception: icp.event,
      }),
    ).toBe(false)
    // Control: the same reset with its signatures present verifies against the same inception.
    expect(await verifyReset({ signed: reset, inception: icp.event })).toBe(true)
  })

  test('verifyRotate answers a malformed `k`, `n` and `d` with false', async () => {
    const prior = { digest: rot.event.p ?? '', n: icp.event.n }
    for (const [member, value] of [
      ['k', 'zNotAnArray'],
      ['n', 'zNotAnArray'],
      ['k', [42]],
      ['d', 'did:key:zNotAnArray'],
      ['d', 7],
    ] as Array<[string, unknown]>) {
      expect(
        await verifyRotate({ signed: withEventMember(rot, member, value) as never, prior }),
      ).toBe(false)
    }
    // Control: the untouched rotate verifies against the same prior, so each rejection above is the
    // member it names and not the surrounding event.
    expect(await verifyRotate({ signed: rot, prior })).toBe(true)
  })
})

describe('a malformed event its own author signed', async () => {
  // Every case above is caught by a signature that no longer matches, which is not the guard under
  // test — it is the guard that happens to run first. These are events the key holder published,
  // signed correctly, with a member of the wrong shape. Only the shape guards reject them, and a
  // reset in particular verifies against the revealed recovery key rather than against `k`, so
  // nothing else ever looks at what it publishes.

  const authority = (seq: number) =>
    deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq }),
      alg: 'EdDSA',
    })
  const recovery = deriveKeyPair({ seed, path: recoveryPath(0), alg: 'EdDSA' })

  /** The rotate, mutated and re-signed by the next key it legitimately reveals. */
  async function signedRotate(member: string, value: unknown): Promise<SignedEvent<RotateEvent>> {
    const event = { ...rot.event, [member]: value } as RotateEvent
    return {
      event,
      sigs: await signEvent(
        event,
        [authority(1).privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }
  }

  /** The reset, mutated and re-signed by the recovery key it reveals. */
  async function signedReset(member: string, value: unknown): Promise<SignedEvent<RotateEvent>> {
    const event = { ...reset.event, [member]: value } as RotateEvent
    return {
      event,
      sigs: await signEvent(
        event,
        [recovery.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
      recoveryKey: encodeKey({ publicKey: recovery.publicKey, alg: 'EdDSA' }),
    }
  }

  /**
   * An inception, mutated and re-signed. Self-certifying works against us here: the DID is the
   * hash of the event, so *any* body is a legitimate inception for the DID it hashes to.
   */
  async function signedInception(
    member: string,
    value: unknown,
  ): Promise<[string, SignedEvent<InceptionEvent>]> {
    const event = { ...icp.event, [member]: value } as InceptionEvent
    const signed = {
      event,
      sigs: await signEvent(
        event as EventCommon,
        [authority(0).privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
    }
    return [didFromInception(event), signed]
  }

  const cases: Array<[string, Array<unknown>, FoldResult]> = [
    [
      'a rotate whose deny snapshot is a scalar',
      [icp, await signedRotate('d', 7)],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose deny snapshot is a string',
      [icp, await signedRotate('d', 'did:key:zAbc')],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose deny snapshot holds a non-string',
      [icp, await signedRotate('d', ['did:key:zAbc', 7])],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose member list is a scalar',
      [icp, await signedRotate('m', 7)],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose member list is a string',
      [icp, await signedRotate('m', 'did:key:zAbc')],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose member list holds a non-object',
      [icp, await signedRotate('m', [null])],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose member list is absent',
      [icp, await signedRotate('m', undefined)],
      { ok: false, reason: 'rotate carries no state snapshot', index: 1 },
    ],
    [
      'a rotate whose `n` is null',
      [icp, await signedRotate('n', null)],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a rotate whose recovery commitment is not a string',
      // `KeyState.recovery` is exported and typed `string`. Nothing in this package reads it yet,
      // which is exactly why it would drift: a rotate is the only event that can replace it.
      [icp, await signedRotate('r', 42)],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a reset whose `k` is a string',
      [icp, await signedReset('k', 'zNotAnArray')],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
    [
      'a reset whose `n` is null',
      [icp, await signedReset('n', null)],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
    [
      'a reset whose member list is a scalar',
      [icp, await signedReset('m', 7)],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a reset whose deny snapshot is a scalar',
      [icp, await signedReset('d', 7)],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
    [
      'a rotate whose `k` holds a nested array',
      [icp, await signedRotate('k', [[]])],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a rotate whose `n` holds a nested array',
      [icp, await signedRotate('n', [[icp.event.n[0]]])],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a rotate whose `ka` holds a number',
      [icp, await signedRotate('ka', [7])],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a rotate whose `ka` is an empty array',
      [icp, await signedRotate('ka', [])],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a rotate whose deny snapshot holds a nested array',
      [icp, await signedRotate('d', [[target]])],
      { ok: false, reason: 'malformed state snapshot', index: 1 },
    ],
    [
      'a rotate whose recovery commitment is an object',
      [icp, await signedRotate('r', { evil: true })],
      { ok: false, reason: 'invalid rotate', index: 1 },
    ],
    [
      'a reset whose recovery commitment is an object',
      [icp, await signedReset('r', { evil: true })],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
    [
      'a reset whose `ka` holds a nested array',
      [icp, await signedReset('ka', [[]])],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
    [
      'a reset whose `n` holds a number',
      [icp, await signedReset('n', [7])],
      { ok: false, reason: 'invalid reset', index: 1 },
    ],
  ]

  for (const [name, log, expected] of cases) {
    test(`${name} is rejected`, async () => {
      expect(
        await foldLog({ did, input: { chain: log as Array<SignedEvent>, events: [] } }),
      ).toEqual(expected)
    })
  }

  test('a rotate whose deny snapshot is well formed still folds', async () => {
    // The control for the snapshot rows above: the same re-signing machinery with a legal `d`.
    const result = await foldLog({
      did,
      input: {
        chain: [icp, await signedRotate('d', [target])],
        events: [],
      },
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 1).deny.has(target)).toBe(true)
  })

  test('an inception whose `n` is null is rejected before the next event reads it', async () => {
    // The commitment goes into `KeyState.next`, which the *next* rotate reads — one event away
    // from the log that caused it. Rejecting at publication is what keeps that read safe.
    const [forgedDID, forged] = await signedInception('n', null)
    const following = await createRotate({
      seed,
      profile: 0,
      did: forgedDID,
      prior: forged.event,
      snapshot: { members: [], deny: [] },
    })
    expect(
      await foldLog({ did: forgedDID, input: { chain: [forged, following], events: [] } }),
    ).toEqual({
      ok: false,
      reason: 'invalid inception',
      index: 0,
    })
  })

  test('an inception whose recovery commitment is not a string is rejected', async () => {
    const [forgedDID, forged] = await signedInception('r', 42)
    expect(await foldLog({ did: forgedDID, input: { chain: [forged], events: [] } })).toEqual({
      ok: false,
      reason: 'invalid inception',
      index: 0,
    })
  })

  test('an unmutated inception still folds', async () => {
    // Control for both rows above: the same re-signing path with nothing changed.
    const [forgedDID, forged] = await signedInception('kt', 1)
    expect((await foldLog({ did: forgedDID, input: { chain: [forged], events: [] } })).ok).toBe(
      true,
    )
  })
})

describe('an event body nested deeper than the canonicalizer will go', () => {
  // `canonicalize` recurses once per nesting level and every path out of the fold canonicalizes the
  // whole body — the signature check hashes it, `digestOf` chains it — so before the bound a member
  // the fold never reads decided how much stack the fold used. V8's `JSON.parse` is iterative and
  // accepts arbitrary depth, so each shape below arrives from ordinary wire bytes.

  const authority = (seq: number) =>
    deriveKeyPair({
      seed,
      path: authorityPath({ profile: 0, gen: 0, seq }),
      alg: 'EdDSA',
    })

  /** `levels` nested arrays around a string, round-tripped through the wire. */
  function nest(levels: number): unknown {
    let json = '"seal"'
    for (let i = 0; i < levels; i++) {
      json = `[${json}]`
    }
    return JSON.parse(json)
  }

  /** The same, nested through objects rather than arrays. */
  function nestObjects(levels: number): unknown {
    let json = '"seal"'
    for (let i = 0; i < levels; i++) {
      json = `{"a":${json}}`
    }
    return JSON.parse(json)
  }

  /**
   * The rotate carrying a member no verifier reads, re-signed, so only the depth guard can reject
   * it.
   *
   * `zz` rather than `a`: the seal is type-checked to a digest string now, so an over-deep `a` is
   * rejected for being the wrong type and would certify the depth guard without running it. An
   * unknown member is also the general case — an event may carry anything, and the depth guard
   * exists for whatever that turns out to be.
   */
  async function rotateWithDeepMember(value: unknown): Promise<SignedEvent<RotateEvent>> {
    const event = { ...rot.event, zz: value } as unknown as RotateEvent
    return JSON.parse(
      JSON.stringify({
        event,
        sigs: await signEvent(
          event,
          [authority(1).privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
        ),
      }),
    ) as SignedEvent<RotateEvent>
  }

  // The event body is the top-level value the canonicalizer sees, so it is depth 1 and the value of
  // its `zz` member is depth 2. `nest(n)` puts its string n levels below that.
  const deepestAccepted = MAX_CANONICAL_DEPTH - 2
  const shallowestRejected = MAX_CANONICAL_DEPTH - 1

  test(`a body reaching exactly ${MAX_CANONICAL_DEPTH} levels folds`, async () => {
    // The control, and the reason the bound is a bound rather than a rejection of nesting: a log
    // this deep is canonicalized, hashed and accepted like any other.
    const result = await foldLog({
      did,
      input: {
        chain: [icp, await rotateWithDeepMember(nest(deepestAccepted))],
        events: [],
      },
    })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(at(result.states, 1).keys).toEqual(rot.event.k)
  })

  test('one level further is rejected with a reason', async () => {
    // Unsigned, because this package cannot sign a body it cannot canonicalize — which is also why
    // the depth guard has to run before the signature check rather than instead of it.
    const log = [
      icp,
      { ...rot, event: { ...rot.event, zz: nest(shallowestRejected) } },
    ] as Array<SignedEvent>
    expect(await foldLog({ did, input: { chain: log, events: [] } })).toEqual({
      ok: false,
      reason: 'malformed event',
      index: 1,
    })
  })

  // 5000 is past the stack, not merely past the bound: before the guard each of these threw a
  // `RangeError` out of the fold. The member is one no verifier reads, so nothing but the envelope
  // guard has a reason to look at it. `nest` builds the deep member directly (see there) — a
  // `JSON.stringify` clone of it here would itself recurse per level and exhaust the stack at suite
  // collection on a runtime with a smaller default stack (Node 24), so the fixtures use the plain
  // wire-form value as-is.
  const abyss = () => nest(5000)
  const chasms: Array<[string, Array<SignedEvent>, FoldResult]> = [
    [
      'an inception carrying an unread member 5000 levels deep',
      [{ ...icp, event: { ...icp.event, zz: abyss() } }] as unknown as Array<SignedEvent>,
      { ok: false, reason: 'malformed event', index: 0 },
    ],
    [
      'a rotate carrying an unread member 5000 levels deep',
      [icp, { ...rot, event: { ...rot.event, zz: abyss() } }] as unknown as Array<SignedEvent>,
      { ok: false, reason: 'malformed event', index: 1 },
    ],
    [
      'a revoke carrying an unread member 5000 levels deep',
      [
        icp,
        { ...revoke, event: { ...revoke.event, zz: abyss() } },
      ] as unknown as Array<SignedEvent>,
      { ok: false, reason: 'malformed event', index: 1 },
    ],
  ]

  for (const [name, log, expected] of chasms) {
    test(`${name} is answered with a reason, not a RangeError`, async () => {
      let result: unknown
      await expect(
        (async () => {
          result = await foldLog({ did, input: { chain: log, events: [] } })
        })(),
      ).resolves.toBeUndefined()
      expect(result).toEqual(expected)
    })
  }

  test('one hostile branch no longer kills duplicity detection for the well-formed ones', async () => {
    // The denial of service `isSignedEventShape`'s docstring names: a thief who cannot produce a
    // valid event crashing duplicity resolution for every well-formed branch beside it.
    const forkA = [icp, await settled([target])]
    const forkB = [icp, await settled([other])]
    const hostile = [
      icp,
      { ...rot, event: { ...rot.event, a: abyss() } },
    ] as unknown as Array<SignedEvent>

    const clean = await resolveBranches({ did, chains: [forkA, forkB] })
    expect(clean.ok).toBe(false)
    if (clean.ok) return
    expect(clean.duplicity.seq).toBe(1)

    let withHostile: unknown
    await expect(
      (async () => {
        withHostile = await resolveBranches({ did, chains: [forkA, hostile, forkB] })
      })(),
    ).resolves.toBeUndefined()
    // Byte-identical to the clean pair: the hostile branch is filtered, not merged.
    expect(withHostile).toEqual(clean)
  })

  test('canonicalBytes itself throws above the bound, for a caller holding its own input', () => {
    // The guard above is what turns this into a reason on the fold's path. Direct callers —
    // `digestOf`, `didFromInception` — still get the throw, which is why the fold checks first.
    // A value nested at the top level is itself depth 1, so `nest(n)` reaches depth n + 1.
    expect(() => canonicalBytes(nest(MAX_CANONICAL_DEPTH - 1))).not.toThrow()
    expect(() => canonicalBytes(nest(MAX_CANONICAL_DEPTH))).toThrow(/nests deeper than/)
    expect(() => canonicalBytes(abyss())).toThrow(/nests deeper than/)
  })

  test('withinCanonicalDepth agrees with canonicalBytes on the boundary', () => {
    // The two are separate implementations of one rule, which is exactly how a guard drifts one
    // level away from the thing it guards.
    // Objects and arrays both count as a level, so both are checked: an event body is an object
    // and its members are whatever the wire carried.
    for (const build of [nest, nestObjects]) {
      for (const levels of [0, 1, deepestAccepted, MAX_CANONICAL_DEPTH - 1]) {
        expect(withinCanonicalDepth({ value: build(levels) }), `${levels} levels`).toBe(true)
        expect(() => canonicalBytes(build(levels))).not.toThrow()
      }
      for (const levels of [MAX_CANONICAL_DEPTH, MAX_CANONICAL_DEPTH + 1, 5000]) {
        expect(withinCanonicalDepth({ value: build(levels) }), `${levels} levels`).toBe(false)
        expect(() => canonicalBytes(build(levels))).toThrow()
      }
    }
    // A cycle is not reachable from `JSON.parse`, but it is reachable from a caller — and it is the
    // one input where an unbounded recursion never returns at all.
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    expect(withinCanonicalDepth({ value: cyclic })).toBe(false)
  })

  test('isCanonicalizable agrees with canonicalBytes on every reason it throws', () => {
    // The predicate the fold's envelope guard asks. `withinCanonicalDepth` answers only the depth
    // half, and the other half — a non-finite number — arrives from `JSON.parse` just as readily,
    // which is how a throw escaped a fold documented total.
    const refused: Array<[string, unknown]> = [
      ['Infinity from the wire', JSON.parse('{"junk":1e400}')],
      ['-Infinity from the wire', JSON.parse('{"junk":-1e400}')],
      ['NaN', { junk: Number.NaN }],
      ['Infinity nested in an array', { k: [1, Number.POSITIVE_INFINITY] }],
      ['a bigint', { junk: 1n }],
      ['a function', { junk: () => 1 }],
      ['a symbol', { junk: Symbol('x') }],
      ['a class instance', { junk: new Date() }],
      ['too deep', nest(MAX_CANONICAL_DEPTH)],
    ]
    for (const [label, value] of refused) {
      expect(isCanonicalizable({ value }), label).toBe(false)
      expect(() => canonicalBytes(value), label).toThrow()
    }

    const accepted: Array<[string, unknown]> = [
      ['a plain event body', { v: 1, t: 'icp', k: ['zAbc'], crit: true }],
      ['null', { junk: null }],
      // `undefined` members are dropped by the canonicalizer rather than encoded, so they are not
      // a reason to refuse — the predicate has to mirror that or it rejects bodies that encode.
      ['an undefined member', { junk: undefined, v: 1 }],
      ['-0', JSON.parse('{"junk":-0}')],
      ['2^53 + 1', JSON.parse('{"junk":9007199254740993}')],
      ['1e21', JSON.parse('{"junk":1e21}')],
      ['a null-prototype object', Object.assign(Object.create(null), { v: 1 })],
      ['at the depth bound', nest(MAX_CANONICAL_DEPTH - 1)],
    ]
    for (const [label, value] of accepted) {
      expect(isCanonicalizable({ value }), label).toBe(true)
      expect(() => canonicalBytes(value), label).not.toThrow()
    }

    // The two spellings this canonicalizer deliberately does not separate, pinned so that a change
    // to either is deliberate. `-0` encodes as `0` (JCS / ES6 `Number::toString`), and `JSON.parse`
    // collapses 2^53 + 1 to 2^53 before anything here sees it — so in both cases the shared digest
    // names one value rather than two.
    expect(digestOf({ n: -0 })).toBe(digestOf({ n: 0 }))
    expect(digestOf(JSON.parse('{"n":9007199254740993}'))).toBe(
      digestOf(JSON.parse('{"n":9007199254740992}')),
    )
    expect(digestOf(JSON.parse('{"n":1e2}'))).toBe(digestOf({ n: 100 }))
  })

  test('a cyclic value is answered rather than hung, by both predicates', () => {
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    expect(isCanonicalizable({ value: cyclic })).toBe(false)
  })
})

describe('resolveBranches() survives a hostile branch', async () => {
  // Two well-formed branches that genuinely fork, plus one an attacker fabricated. Before the shape
  // guards the fabricated branch threw a TypeError out of `resolveBranches`, which is a denial of
  // service on the one mechanism that exists to detect a key-takeover fork.
  const forkA = [icp, await settled([target])]
  const forkB = [icp, await settled([other])]
  const hostile = [icp, withoutEventMember(rot, 'k')] as Array<SignedEvent>

  test('still reports duplicity among the well-formed branches', async () => {
    const result = await resolveBranches({ did, chains: [forkA, hostile, forkB] })
    expect(result.ok).toBe(false)
    if (result.ok) return
    expect(result.duplicity.gen).toBe(0)
    expect(result.duplicity.seq).toBe(1)
    // Control: the same two branches without the hostile one report the same duplicity, so the
    // hostile branch is filtered rather than participating.
    expect(await resolveBranches({ did, chains: [forkA, forkB] })).toEqual(result)
  })

  test('still picks the winner when one exists', async () => {
    // `superseded` is 0, not 1: `[icp]` is a prefix of the winner, so it was extended rather than
    // contradicted and none of its events were discarded. The hostile branch never folded, so
    // nothing of it is counted either.
    const result = await resolveBranches({ did, chains: [hostile, [icp, rot], [icp]] })
    expect(result).toEqual({ ok: true, winner: [icp, rot], superseded: 0 })
  })

  test('reports no valid history when every branch is hostile', async () => {
    expect(
      await resolveBranches({
        did,
        chains: [hostile, [null] as unknown as Array<SignedEvent>],
      }),
    ).toEqual({
      ok: false,
      failure: 'no-valid-branch',
      duplicity: { gen: -1, seq: -1, digests: ['', ''] },
    })
  })

  // One row per shape a branch can arrive in, each asserted equal to the clean pair's answer:
  // filtering a hostile branch has to be indistinguishable from never having been handed it, or a
  // thief can change what duplicity resolution reports by adding branches nobody can verify.
  const clean = await resolveBranches({ did, chains: [forkA, forkB] })
  const hostiles: Array<[string, unknown]> = [
    ['a nested-array entry', [icp, [rot]]],
    ['a rotate whose `g` is an object', [icp, { event: { ...rot.event, g: {} }, sigs: rot.sigs }]],
    ['a branch that is not an array', 'nope'],
    ['a branch that is null', null],
    ['an empty branch', []],
    ['a branch of one hostile entry', [null]],
  ]

  for (const [name, branch] of hostiles) {
    test(`duplicity is still reported alongside ${name}`, async () => {
      let result: unknown
      await expect(
        (async () => {
          result = await resolveBranches({
            did,
            chains: [forkA, branch as Array<SignedEvent>, forkB],
          })
        })(),
      ).resolves.toBeUndefined()
      expect(result).toEqual(clean)
    })
  }

  test('every branch hostile reports the no-valid-history sentinel', async () => {
    const result = await resolveBranches({
      did,
      chains: hostiles.map(([, h]) => h) as Array<Array<SignedEvent>>,
    })
    expect(result).toEqual({
      ok: false,
      failure: 'no-valid-branch',
      duplicity: { gen: -1, seq: -1, digests: ['', ''] },
    })
  })
})
