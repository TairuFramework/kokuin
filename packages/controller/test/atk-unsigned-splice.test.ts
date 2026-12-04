import { describe, expect, test } from 'vitest'

import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type SignedEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { resolveBranches } from '../src/supersede.js'

const seed = new Uint8Array(32).fill(1)
const deviceX = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function build() {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const rot = await createRotate({
    seed,
    profile: 0,
    did,
    prior: icp.event,
    snapshot: { members: [], deny: [] },
  })
  const denying = await createRotate({
    seed,
    profile: 0,
    did,
    prior: rot.event,
    snapshot: { members: [], deny: [deviceX] },
  })
  return { icp, did, rot, denying, honest: [icp, rot, denying] }
}

function forged(did: string, priorDigest: string, over: Record<string, unknown> = {}): SignedEvent {
  return {
    event: {
      v: 1,
      t: 'nop',
      i: did,
      g: 9_007_199_254_740_991,
      s: 9_007_199_254_740_991,
      p: priorDigest,
      crit: false,
      ...over,
    },
    sigs: [],
  } as unknown as SignedEvent
}

async function digestOfPrefix(did: string, events: Array<SignedEvent>): Promise<string> {
  const r = await foldLog({ did, input: { chain: events, events: [] } })
  if (!r.ok) throw new Error(`prefix does not fold: ${r.reason}`)
  const head = r.states[r.states.length - 1]
  if (head === undefined) throw new Error('prefix has no states')
  return head.digest
}

describe('ATTACK (closed): an unsigned, unknown, non-critical event carries an unchecked (g, s)', () => {
  test('ROW 1 (attack): a truncated log + one unsigned event no longer beats the honest branch', async () => {
    const { icp, did, honest } = await build()
    const attackBranch = [icp, forged(did, await digestOfPrefix(did, [icp]))]

    const attackFolds = await foldLog({ did, input: { chain: attackBranch, events: [] } })

    const result = await resolveBranches({ did, chains: [honest, attackBranch] })

    expect(attackFolds.ok).toBe(false)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect((await foldLog({ did, input: { chain: result.winner, events: [] } })).ok).toBe(true)
    expect(result.winner).toBe(honest)
    expect(result.superseded).toBe(0)
  })

  test('ROW 2 (control: criticality is the lever): the same event with crit:true loses', async () => {
    const { icp, did, honest } = await build()
    const critBranch = [icp, forged(did, await digestOfPrefix(did, [icp]), { crit: true })]
    const folds = await foldLog({ did, input: { chain: critBranch, events: [] } })

    const result = await resolveBranches({ did, chains: [honest, critBranch] })
    expect(folds.ok).toBe(false)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.winner).toBe(honest)
  })

  test('ROW 3 (control: the spoofed (g,s) is the lever): honest (g,s) on the same event loses', async () => {
    const { icp, did, honest } = await build()
    const tameBranch = [icp, forged(did, await digestOfPrefix(did, [icp]), { g: 0, s: 1 })]
    const folds = await foldLog({ did, input: { chain: tameBranch, events: [] } })

    const result = await resolveBranches({ did, chains: [honest, tameBranch] })
    expect(folds.ok).toBe(true)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.winner).toBe(honest)
  })

  test('ROW 4 (control: chaining IS enforced): a wrong `p` is rejected', async () => {
    const { icp, did } = await build()
    const bad = await foldLog({
      did,
      input: { chain: [icp, forged(did, 'zNotTheDigest')], events: [] },
    })
    expect(bad.ok).toBe(false)
  })

  test('ROW 5 (control: `i` IS enforced): a wrong controller is rejected', async () => {
    const { icp, did } = await build()
    const bad = await foldLog({
      did,
      input: {
        chain: [
          icp,
          forged(did, await digestOfPrefix(did, [icp]), { i: 'did:kokuin:zSomeoneElse' }),
        ],
        events: [],
      },
    })
    expect(bad.ok).toBe(false)
  })

  test('ROW 6: no signature is checked at all — an arbitrary `sigs` blob is still accepted', async () => {
    const { icp, did } = await build()
    const junkSigs = {
      ...forged(did, await digestOfPrefix(did, [icp]), { g: 0, s: 1 }),
      sigs: ['AAAA', 'not-base64url-at-all', ''],
    } as unknown as SignedEvent
    const r = await foldLog({ did, input: { chain: [icp, junkSigs], events: [] } })
    expect(r.ok).toBe(true)

    const atFabricatedPosition = {
      ...forged(did, await digestOfPrefix(did, [icp])),
      sigs: ['AAAA', 'not-base64url-at-all', ''],
    } as unknown as SignedEvent
    const spoofed = await foldLog({
      did,
      input: { chain: [icp, atFabricatedPosition], events: [] },
    })
    expect(spoofed.ok).toBe(false)
  })

  test('ROW 7: the forged event is also splice-able into the middle of the honest log', async () => {
    const { icp, did, rot, denying, honest } = await build()
    const spliced = [
      icp,
      forged(did, await digestOfPrefix(did, [icp]), { g: 0, s: 1 }),
      rot,
      denying,
    ]
    const a = await foldLog({ did, input: { chain: honest, events: [] } })
    const b = await foldLog({ did, input: { chain: spliced, events: [] } })
    if (a.ok && b.ok) {
    }
    expect(b.ok).toBe(true)
  })

  test('ROW 8: a forged event no longer outranks a legitimate reset', async () => {
    const { icp, did, honest } = await build()
    const attackBranch = [icp, forged(did, await digestOfPrefix(did, [icp]))]
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const recovered = [icp, reset]
    const result = await resolveBranches({ did, chains: [recovered, attackBranch, honest] })
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.winner).toBe(recovered)
  })
})
