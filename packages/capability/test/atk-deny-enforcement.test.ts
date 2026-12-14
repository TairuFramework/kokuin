import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  foldLog,
  isControllerLog,
  type SignedEvent,
} from '@kokuin/controller'
import {
  type MethodRegistry,
  normalizeDID,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { checkCapability, createCapability, now } from '../src/index.js'
import {
  authorityIdentity as createSigningIdentity,
  authorityIdentity as randomIdentity,
} from './authority-fixture.js'

const seed = new Uint8Array(32).fill(31)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const controller = await createControllerIdentity({
  seed,
  profile: 0,
  log: { chain: [inception], events: [] },
})

let log: Array<SignedEvent> = [inception]
const methods: MethodRegistry = [
  createControllerResolver({
    loadLog: async (asked) => (asked === did ? { chain: log, events: [] } : undefined),
  }),
]

async function revokeOf(target: string): Promise<SignedEvent> {
  return await createRotate({
    seed,
    profile: 0,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [target] },
  })
}

async function mintFor(audienceID: string): Promise<string> {
  const capability = await createCapability({
    signer: controller,
    payload: { sub: did, aud: audienceID, act: 'write', res: 'doc/1', exp: now() + 3600 },
    header: undefined,
    methods,
  })
  return stringifyToken(capability)
}

async function invoke(holder: SigningIdentity, cap: string): Promise<void> {
  await checkCapability({
    permission: { act: 'write', res: 'doc/1' },
    payload: { iss: holder.id, sub: did, cap: [cap] },
    methods,
  })
}

const delegate = createSigningIdentity({ privateKey: new Uint8Array(32).fill(41) })
const bystander = createSigningIdentity({ privateKey: new Uint8Array(32).fill(43) })

describe('deny-set enforcement: is a revoked audience actually REFUSED?', () => {
  test('ROW 1 (attack): a revoked device presents its still-unexpired capability', async () => {
    log = [inception]
    const cap = await mintFor(delegate.id)
    let before: unknown = 'accepted'
    await invoke(delegate, cap).catch((e) => {
      before = e
    })
    expect(before).toBe('accepted')

    log = [inception, await revokeOf(delegate.id)]
    expect((await foldLog({ did, input: { chain: log, events: [] } })).ok).toBe(true)
    let after: unknown = 'accepted'
    await invoke(delegate, cap).catch((e) => {
      after = e
    })
    expect(String(after)).toMatch(/audience is revoked by the subject/)
  })

  test('ROW 2 (control: denial is the cause, not the revoke event): a bystander still verifies', async () => {
    log = [inception]
    const capB = await mintFor(bystander.id)
    log = [inception, await revokeOf(delegate.id)]
    let outcome: unknown = 'accepted'
    await invoke(bystander, capB).catch((e) => {
      outcome = e
    })
    expect(outcome).toBe('accepted')
  })

  test('ROW 3: a forged unsigned non-critical event appended after the revoke does NOT clear it', async () => {
    log = [inception]
    const cap = await mintFor(delegate.id)
    const revoke = await revokeOf(delegate.id)
    const base = await foldLog({ did, input: { chain: [inception, revoke], events: [] } })
    if (!base.ok) throw new Error('fixture')
    const priorState = base.states[1]
    if (priorState === undefined) throw new Error('fixture')
    const forged = {
      event: {
        v: 1,
        t: 'nop',
        i: did,
        g: 0,
        s: 99,
        p: priorState.digest,
        crit: false,
      },
      sigs: [],
    } as unknown as SignedEvent
    log = [inception, revoke, forged]
    expect(isControllerLog({ chain: log, events: [] })).toBe(true)
    const folded = await foldLog({ did, input: { chain: log, events: [] } })
    let outcome: unknown = 'accepted'
    await invoke(delegate, cap).catch((e) => {
      outcome = e
    })
    expect(folded.ok).toBe(false)
    expect(outcome).not.toBe('accepted')
    expect(String(outcome)).toMatch(/sequence gap at event 2/)

    log = [inception, revoke]
    let control: unknown = 'accepted'
    await invoke(delegate, cap).catch((e) => {
      control = e
    })
    expect(String(control)).toMatch(/audience is revoked by the subject/)
  })

  test('ROW 4: an unloadable log fails the check CLOSED rather than answering "nobody is revoked"', async () => {
    log = [inception, await revokeOf(delegate.id)]
    const cap = await mintFor(delegate.id)
    const broken: MethodRegistry = [createControllerResolver({ loadLog: async () => undefined })]
    let outcome: unknown = 'accepted'
    await checkCapability({
      permission: { act: 'write', res: 'doc/1' },
      payload: { iss: delegate.id, sub: did, cap: [cap] },
      methods: broken,
    }).catch((e) => {
      outcome = e
    })
    expect(outcome).not.toBe('accepted')
  })

  test('ROW 5 (evasion attempt): peer:4 long/short spelling asymmetry', async () => {
    const device = await randomIdentity()
    const long = device.id
    const short = normalizeDID(long)

    log = [inception]
    const capLong = await mintFor(long)
    log = [inception, await revokeOf(short)]
    let a: unknown = 'accepted'
    await invoke(device, capLong).catch((e) => {
      a = e
    })

    log = [inception]
    const capShort = await mintFor(short)
    log = [inception, await revokeOf(long)]
    let b: unknown = 'accepted'
    await invoke(device, capShort).catch((e) => {
      b = e
    })
    expect(String(a)).toMatch(/audience is revoked/)
    expect(String(b)).toMatch(/audience is revoked/)
  })
})
