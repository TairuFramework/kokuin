import { describe, expect, test } from 'vitest'

import {
  createInception,
  createRotate,
  didFromInception,
  type SignedEvent,
  verifySignatures,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { resolveBranches } from '../src/supersede.js'

const seed = new Uint8Array(32).fill(1)
const deviceX = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

function fromWire(json: string): unknown {
  return JSON.parse(json)
}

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
  return { icp, did, rot, honest: [icp, rot] }
}

describe('ATTACK: a non-finite number reaches `canonicalBytes` and breaks fold totality', () => {
  test('ROW 0 (premise): `1e400` off the wire is Infinity, and the envelope guard admits it', () => {
    const parsed = fromWire('{"v":1,"junk":1e400}') as Record<string, unknown>
    expect(Number.isFinite(parsed.junk as number)).toBe(false)
  })

  test('ROW 1 (closed): a forged inception carrying `1e400` makes foldLog FAIL, not throw', async () => {
    const { did } = await build()
    const hostile = fromWire(
      '{"event":{"v":1,"t":"icp","g":0,"s":0,"crit":true,"k":["zAbc"],"ka":["zAbc"],"n":["zAbc"],"kt":1,"nt":1,"r":"zAbc","junk":1e400},"sigs":[]}',
    ) as SignedEvent

    let thrown: unknown
    let returned: unknown
    try {
      returned = await foldLog({ did, input: { chain: [hostile], events: [] } })
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeUndefined()
    expect(returned).toEqual({ ok: false, reason: 'malformed event', index: 0 })
  })

  test('ROW 2 (control): the identical event with a FINITE `junk` returns a FoldResult', async () => {
    const { did } = await build()
    const tame = fromWire(
      '{"event":{"v":1,"t":"icp","g":0,"s":0,"crit":true,"k":["zAbc"],"ka":["zAbc"],"n":["zAbc"],"kt":1,"nt":1,"r":"zAbc","junk":1},"sigs":[]}',
    ) as SignedEvent

    let thrown: unknown
    let returned: unknown
    try {
      returned = await foldLog({ did, input: { chain: [tame], events: [] } })
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeUndefined()
    expect(returned).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
  })

  test('ROW 3 (closed): the same trick past the inception — answered at any log position', async () => {
    const { icp, did, honest } = await build()
    const good = await foldLog({ did, input: { chain: [icp], events: [] } })
    if (!good.ok) throw new Error('fixture')
    const head = good.states[0]
    if (head === undefined) throw new Error('fixture')
    const raw = `{"event":{"v":1,"t":"rev","i":${JSON.stringify(did)},"g":0,"s":1,"p":${JSON.stringify(
      head.digest,
    )},"crit":true,"x":${JSON.stringify(deviceX)},"junk":JUNK},"sigs":["AAAA"]}`
    const wire = fromWire(raw.replace('JUNK', '1e400')) as SignedEvent

    let thrown: unknown
    let hostileResult: unknown
    try {
      hostileResult = await foldLog({ did, input: { chain: [icp, wire], events: [] } })
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeUndefined()
    expect(hostileResult).toEqual({ ok: false, reason: 'malformed event', index: 1 })

    const tame = fromWire(raw.replace('JUNK', '1')) as SignedEvent
    const control = await foldLog({ did, input: { chain: [icp, tame], events: [] } })
    expect(control).toEqual({ ok: false, reason: 'unknown critical event type: rev', index: 1 })
    expect(honest.length).toBe(2)
  })

  test('ROW 4 (closed): a hostile branch is filtered, and the honest one still wins', async () => {
    const { did, honest } = await build()
    const hostile = fromWire(
      '{"event":{"v":1,"t":"icp","g":0,"s":0,"crit":true,"k":["zAbc"],"ka":["zAbc"],"n":["zAbc"],"kt":1,"nt":1,"r":"zAbc","junk":1e400},"sigs":[]}',
    ) as SignedEvent

    const aloneOk = await resolveBranches({ did, chains: [honest] })

    let thrown: unknown
    let together: unknown
    try {
      together = await resolveBranches({ did, chains: [honest, [hostile]] })
    } catch (error) {
      thrown = error
    }
    expect(aloneOk.ok).toBe(true)
    expect(thrown).toBeUndefined()
    expect(together).toEqual(aloneOk)
  })

  test('ROW 6 (closed): the exported `verifySignatures` is documented total and now is', async () => {
    const event = fromWire('{"v":1,"t":"rev","g":0,"s":1,"crit":true,"junk":1e400}') as never
    let thrown: unknown
    let answered: unknown
    try {
      answered = await verifySignatures({ event, sigs: ['AAAA'], keys: ['zAbc'] })
    } catch (error) {
      thrown = error
    }
    const tame = fromWire('{"v":1,"t":"rev","g":0,"s":1,"crit":true,"junk":1}') as never
    expect(thrown).toBeUndefined()
    expect(answered).toBe(false)
    expect(await verifySignatures({ event: tame, sigs: ['AAAA'], keys: ['zAbc'] })).toBe(false)
  })

  test('ROW 7 (the other spellings): NaN and -Infinity are refused, `-0` and 2^53+1 are not', async () => {
    const { did } = await build()
    const body = (junk: string) => {
      return fromWire(
        `{"event":{"v":1,"t":"icp","g":0,"s":0,"crit":true,"k":["zAbc"],"ka":["zAbc"],"n":["zAbc"],"kt":1,"nt":1,"r":"zAbc","junk":${junk}},"sigs":[]}`,
      ) as SignedEvent
    }

    for (const [, event] of [
      ['-1e400', body('-1e400')],
      ['NaN', { event: { ...(body('1').event as object), junk: Number.NaN }, sigs: [] }],
    ] as Array<[string, SignedEvent]>) {
      const result = await foldLog({ did, input: { chain: [event], events: [] } })
      expect(result).toEqual({ ok: false, reason: 'malformed event', index: 0 })
    }

    for (const junk of ['-0', '9007199254740993', '1e21']) {
      const result = await foldLog({ did, input: { chain: [body(junk)], events: [] } })
      expect(result).toEqual({ ok: false, reason: 'invalid inception', index: 0 })
    }
  })
})
