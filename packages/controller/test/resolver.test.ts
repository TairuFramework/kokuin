import { type DIDMethodResolver, encodePeer4, normalizeDID } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { decodeKey } from '../src/keys.js'
import { type ControllerResolver, createControllerResolver } from '../src/resolver.js'
import { fixedViewResolver } from './fixed-view.js'
import { buildTwoKeyLog, strangerKey } from './two-key-log.js'

const at = <TValue>(items: ReadonlyArray<TValue>, i: number): TValue => {
  const v = items[i]
  if (v === undefined) throw new Error(`expected element at ${i}`)
  return v
}

const seed = new Uint8Array(32).fill(1)
const device = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function build() {
  const icp = await createInception({ seed, profile: 0 })
  return { icp, did: didFromInception(icp.event) }
}

describe('createControllerResolver()', () => {
  test('registers for the kokuin method', () => {
    const resolver = createControllerResolver({ loadLog: async () => undefined })
    expect(resolver.method).toBe('kokuin')
  })

  test('resolves the current signing key from the folded log', async () => {
    const { icp, did } = await build()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp], events: [] }),
    })
    const resolved = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
    })
    expect(resolved.alg).toBe('ML-DSA-65-Ed25519')
    expect(resolved.publicKey).toEqual(decodeKey(at(icp.event.k, 0)).publicKey)
  })

  test('rejects a DID with no log rather than returning a guess', async () => {
    const { icp, did } = await build()
    const resolver = createControllerResolver({ loadLog: async () => undefined })
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toThrow(/Unknown DID/)
  })

  test('rejects a log that does not fold to the requested DID', async () => {
    const { icp } = await build()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp], events: [] }),
    })
    await expect(
      resolver.resolve({
        did: 'did:kokuin:zWRONG',
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toThrow()
  })

  test('resolves the rotated key after a rotation, not the original', async () => {
    const { icp, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, rot], events: [] }),
    })
    const resolved = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
    })
    expect(resolved.publicKey).toEqual(decodeKey(at(rot.event.k, 0)).publicKey)
    expect(resolved.publicKey).not.toEqual(decodeKey(at(icp.event.k, 0)).publicKey)
  })
})

describe('createControllerResolver().resolve() with a kid', () => {
  test('refuses a log publishing two signing keys', async () => {
    const { did, log, controllerKey } = await buildTwoKeyLog(seed)
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })
    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority', kid: keyTarget(controllerKey) } }),
    ).rejects.toThrow(/invalid inception/)
  })

  test('refuses a missing kid', async () => {
    const { icp, did } = await build()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp], events: [] }),
    })
    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority' } }),
    ).rejects.toMatchObject({
      name: 'IssuerKeyNotFoundError',
    })
  })

  test('a kid naming a key this profile never published is rejected', async () => {
    const { did, icp } = await build()
    const log = [icp]
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })
    const stranger = strangerKey()

    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority', kid: keyTarget(stranger) } }),
    ).rejects.toThrow(
      `Controller ${did} kid names a key that is not current: ${keyTarget(stranger)}`,
    )
    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(stranger) },
      }),
    ).rejects.toThrow(
      `Controller ${did} kid names a key outside the current generation: ${keyTarget(stranger)}`,
    )
  })

  test('a kid naming a key the log rotated away is historic-only', async () => {
    const { icp, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, rot], events: [] }),
    })
    const retired = at(icp.event.k, 0)

    const resolved = await resolver.resolveHistoric?.({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(retired) },
    })
    expect(resolved?.publicKey).toEqual(decodeKey(retired).publicKey)
    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority', kid: keyTarget(retired) } }),
    ).rejects.toThrow(/kid names a key that is not current/)
    const head = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
    })
    expect(head.publicKey).toEqual(decodeKey(at(rot.event.k, 0)).publicKey)
  })

  test('a kid naming a key from a superseded generation is rejected', async () => {
    const { icp, did } = await build()
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, reset], events: [] }),
    })
    const retired = at(icp.event.k, 0)

    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(retired) },
      }),
    ).rejects.toThrow(/kid names a key outside the current generation/)
    const preReset = createControllerResolver({
      loadLog: async () => ({ chain: [icp], events: [] }),
    })
    const resolved = await preReset.resolveHistoric?.({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(retired) },
    })
    expect(resolved?.publicKey).toEqual(decodeKey(retired).publicKey)
  })

  test('a kid that is not a fragment is rejected rather than matched bare', async () => {
    const { did, icp } = await build()
    const log = [icp]
    const controllerKey = icp.event.k[0] as string
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })

    await expect(
      resolver.resolve({ did, header: { keyPurpose: 'authority', kid: controllerKey } }),
    ).rejects.toThrow(`Controller ${did} kid is not a key fragment: ${controllerKey}`)
  })
})

describe('createControllerResolver() and a revoked key', () => {
  async function revokedKeyLog() {
    const { icp, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = at(icp.event.k, 0)
    const rev = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rot.event,
      snapshot: { members: [], deny: [keyTarget(leaked)] },
    })
    return { did, leaked, rot, rev, rotated: [icp, rot], revoked: [icp, rot, rev] }
  }

  test('resolveHistoric refuses it — which the rotate alone does not', async () => {
    const { did, leaked, rotated, revoked } = await revokedKeyLog()

    const afterRotate = createControllerResolver({
      loadLog: async () => ({ chain: rotated, events: [] }),
    })
    await expect(
      afterRotate.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(leaked) },
      }),
    ).resolves.toEqual({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: decodeKey(leaked).publicKey,
    })

    const afterRevoke = createControllerResolver({
      loadLog: async () => ({ chain: revoked, events: [] }),
    })
    await expect(
      afterRevoke.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(leaked) },
      }),
    ).rejects.toThrow(
      `Controller ${did} kid names a key the controller has revoked: ${keyTarget(leaked)}`,
    )
  })

  test('the denial is evaluated at the head, not at the position the key was found at', async () => {
    const { did, leaked, revoked } = await revokedKeyLog()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: revoked, events: [] }),
    })
    const folded = await foldLog({ did, input: { chain: revoked, events: [] } })
    if (!folded.ok) throw new Error('did not fold')
    expect(at(folded.states, 0).keys).toContain(leaked)
    expect(at(folded.states, 0).deny.size).toBe(0)

    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(leaked) },
      }),
    ).rejects.toThrow(/has revoked/)
  })

  test('the rest of the profile keeps resolving', async () => {
    const { did, rot, rev, revoked } = await revokedKeyLog()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: revoked, events: [] }),
    })
    const current = at(rev.event.k, 0)

    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(rev.event.k[0] as string) },
      }),
    ).resolves.toEqual({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: decodeKey(current).publicKey,
    })
    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(current) },
      }),
    ).resolves.toBeDefined()
    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(at(rot.event.k, 0)) },
      }),
    ).resolves.toBeDefined()
    await expect(resolver.resolveAgreementKey?.(did)).resolves.toHaveLength(1)
  })

  test('a later snapshot cannot lift it', async () => {
    const { did, leaked, rev, revoked } = await revokedKeyLog()
    const cleared = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rev.event,
      snapshot: { members: [], deny: [] },
    })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [...revoked, cleared], events: [] }),
    })

    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(leaked) },
      }),
    ).rejects.toThrow(/snapshot drops a retired key denial/)
  })
})

describe('createControllerResolver() shared folds', () => {
  test('two concurrent resolutions of one DID share a single fold', async () => {
    const { icp, did } = await build()
    let release: () => void = () => {}
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    let entered = 0
    const resolver = createControllerResolver({
      loadLog: async () => {
        entered++
        setTimeout(release, 0)
        await gate
        return { chain: [icp], events: [] }
      },
    })

    const [first, second] = await Promise.all([
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ])
    expect(entered).toBe(1)
    expect(first.publicKey).toEqual(decodeKey(at(icp.event.k, 0)).publicKey)
    expect(second.publicKey).toEqual(first.publicKey)
  })

  test('a later resolution refolds — the shared fold is not a cache', async () => {
    const { icp, did } = await build()
    let log: Array<SignedEvent> = [icp]
    let calls = 0
    const resolver = createControllerResolver({
      loadLog: async () => {
        calls++
        return { chain: log, events: [] }
      },
    })

    const before = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
    })
    expect(before.publicKey).toEqual(decodeKey(at(icp.event.k, 0)).publicKey)

    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    log = [icp, rot]
    const after = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
    })

    expect(calls).toBe(2)
    expect(after.publicKey).toEqual(decodeKey(at(rot.event.k, 0)).publicKey)
    expect(after.publicKey).not.toEqual(before.publicKey)
  })

  test('a failed resolution does not stick — the next one retries', async () => {
    const { icp, did } = await build()
    let calls = 0
    const resolver = createControllerResolver({
      loadLog: async () => {
        if (++calls === 1) throw new Error('store unavailable')
        return { chain: [icp], events: [] }
      },
    })

    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toThrow('store unavailable')
    const resolved = await resolver.resolve({
      did,
      header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
    })
    expect(calls).toBe(2)
    expect(resolved.publicKey).toEqual(decodeKey(at(icp.event.k, 0)).publicKey)
  })

  test('a loadLog that re-enters before its first await does not recurse', async () => {
    const { icp, did } = await build()
    let calls = 0
    const resolver: DIDMethodResolver = createControllerResolver({
      loadLog: async () => {
        calls++
        void resolver
          .resolve({
            did,
            header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
          })
          .catch(() => undefined)
        return { chain: [icp], events: [] }
      },
    })

    const outcome = await Promise.race([
      resolver
        .resolve({
          did,
          header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
        })
        .then(() => 'resolved'),
      new Promise((resolve) => setTimeout(() => resolve('timer fired'), 50)),
    ])
    expect(calls).toBe(1)
    expect(outcome).toBe('resolved')
  })
})

describe('createControllerResolver().resolveAgreementKey()', () => {
  test('resolves the agreement key set from the folded state', async () => {
    const { icp, did } = await build()
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp], events: [] }),
    })
    const keys = await resolver.resolveAgreementKey?.(did)
    expect(keys).toHaveLength(1)
    const key = keys?.[0]
    if (key === undefined) throw new Error('expected an agreement key')
    expect(key.alg).toBe('X-Wing')
    expect(key.publicKey).toEqual(decodeKey(at(icp.event.ka, 0)).publicKey)
    expect(key.encoded).toBe(at(icp.event.ka, 0))
  })

  test('reflects a rotation rather than the inception', async () => {
    const { icp, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [icp, rot], events: [] }),
    })
    const keys = await resolver.resolveAgreementKey?.(did)
    const key = keys?.[0]
    if (key === undefined) throw new Error('expected an agreement key')
    expect(key.publicKey).toEqual(decodeKey(at(rot.event.ka, 0)).publicKey)
    expect(key.encoded).toBe(at(rot.event.ka, 0))
    expect(key.publicKey).not.toEqual(decodeKey(at(icp.event.ka, 0)).publicKey)
  })

  test('rejects an unknown DID the same way resolve does', async () => {
    const { did } = await build()
    const resolver = createControllerResolver({ loadLog: async () => undefined })
    await expect(resolver.resolveAgreementKey?.(did)).rejects.toThrow(/Unknown DID/)
  })
})

describe('a resolver over a fixed view', () => {
  test('answers for its own DID and refuses every other', async () => {
    const { icp, did } = await build()
    const rot = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const result = await foldLog({ did, input: { chain: [icp, rot], events: [] } })
    if (!result.ok) throw new Error('did not fold')
    const resolver = fixedViewResolver(did, result.states, result.head)

    expect(resolver.method).toBe('kokuin')
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
      }),
    ).resolves.toEqual({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: decodeKey(at(rot.event.k, 0)).publicKey,
    })
    await expect(
      resolver.resolveHistoric?.({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).resolves.toBeDefined()
    await expect(
      resolver.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toThrow(/not current/)
    await expect(resolver.resolveDenySet?.(did)).resolves.toEqual(new Set())
    await expect(resolver.resolveAgreementKey?.(did)).resolves.toHaveLength(1)

    const stranger = 'did:kokuin:zStranger'
    await expect(
      resolver.resolve({
        did: stranger,
        header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
      }),
    ).rejects.toThrow(`Unknown DID: ${stranger}`)
    await expect(
      resolver.resolveHistoric?.({
        did: stranger,
        header: { keyPurpose: 'authority', kid: keyTarget(rot.event.k[0] as string) },
      }),
    ).rejects.toThrow(/Unknown DID/)
    await expect(resolver.resolveDenySet?.(stranger)).rejects.toThrow(/Unknown DID/)
    await expect(resolver.resolveAgreementKey?.(stranger)).rejects.toThrow(/Unknown DID/)
  })

  test('refuses a head key the state it was handed also denies', async () => {
    const { icp, did } = await build()
    const result = await foldLog({ did, input: { chain: [icp], events: [] } })
    if (!result.ok) throw new Error('did not fold')
    const head = at(result.states, 0)
    const target = keyTarget(at(head.keys, 0))

    await expect(
      fixedViewResolver(did, [head], head).resolve({
        did,
        header: { keyPurpose: 'authority', kid: target },
      }),
    ).resolves.toEqual({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: decodeKey(at(head.keys, 0)).publicKey,
    })

    const denied = { ...head, deny: new Set([target]) }
    const denying = fixedViewResolver(did, [denied], denied)
    await expect(
      denying.resolve({ did, header: { keyPurpose: 'authority', kid: target } }),
    ).rejects.toThrow(/has revoked/)
    await expect(
      denying.resolve({
        did,
        header: { keyPurpose: 'authority', kid: keyTarget(icp.event.k[0] as string) },
      }),
    ).rejects.toThrow(/has revoked/)
  })

  test('drops an agreement key the state it was handed denies', async () => {
    const { icp, did } = await build()
    const result = await foldLog({ did, input: { chain: [icp], events: [] } })
    if (!result.ok) throw new Error('did not fold')
    const head = at(result.states, 0)

    expect(await fixedViewResolver(did, [head], head).resolveAgreementKey?.(did)).toHaveLength(1)
    const denied = { ...head, deny: new Set([keyTarget(at(head.agreement, 0))]) }
    const denying = fixedViewResolver(did, [denied], denied)
    expect(await denying.resolveAgreementKey?.(did)).toEqual([])
  })

  test('carries the deny set of the position it was built at', async () => {
    const { icp, did } = await build()
    const rev = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [device] },
    })
    const result = await foldLog({ did, input: { chain: [icp, rev], events: [] } })
    if (!result.ok) throw new Error('did not fold')

    await expect(
      fixedViewResolver(did, result.states.slice(0, 1), at(result.states, 0)).resolveDenySet?.(did),
    ).resolves.toEqual(new Set())
    await expect(
      fixedViewResolver(did, result.states, result.head).resolveDenySet?.(did),
    ).resolves.toEqual(new Set([device]))
  })
})

describe('canonical peer:4 deny sets', () => {
  test.each(['long', 'short'] as const)(
    'retains raw entries and canonicalises a %s-form denial',
    async (form) => {
      const { icp, did } = await build()
      const { longForm, shortForm } = encodePeer4({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [
          { id: '#key-0', type: 'Multikey', publicKeyMultibase: at(icp.event.k, 0) },
        ],
        authentication: ['#key-0'],
      })
      const raw = form === 'long' ? longForm : shortForm
      const targets = [raw, device, keyTarget('zRetiredKey')]
      const rot = await createRotate({
        seed,
        profile: 0,
        did,
        prior: icp.event,
        snapshot: { members: [], deny: targets },
      })
      const log = { chain: [icp, rot], events: [] }
      const folded = await foldLog({ did, input: log })
      if (!folded.ok) throw new Error(folded.reason)
      const resolver = createControllerResolver({ loadLog: async () => log })
      for (const view of [
        resolver,
        resolver.frozen(),
        fixedViewResolver(did, folded.states, folded.head),
      ]) {
        const denied = await view.resolveDenySet?.(did)
        expect(denied?.has(raw)).toBe(true)
        expect(denied?.has(shortForm)).toBe(true)
        expect(denied?.has(normalizeDID(longForm))).toBe(true)
        expect(denied?.has(device)).toBe(true)
        expect(denied?.has(keyTarget('zRetiredKey'))).toBe(true)
      }
      expect([...folded.head.deny]).toEqual(targets)
    },
  )
})

test('a controller resolver wrapper can freeze a DID method view without member listing', () => {
  const delegate = createControllerResolver({ loadLog: async () => undefined })
  const view = { method: delegate.method, resolve: delegate.resolve }
  const wrapper: ControllerResolver = { ...view, frozen: () => view }
  expect(wrapper.frozen().method).toBe('kokuin')
})
