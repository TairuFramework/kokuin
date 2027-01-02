import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import {
  createSigningIdentity,
  encodePublicKey,
  type SignedToken,
  verifyToken,
} from '@kokuin/token'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import HDKey from 'micro-key-producer/slip10.js'
import { beforeEach, expect, test, vi } from 'vitest'

import {
  type ControllerIdentity,
  createAdd,
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createMemoryLogStore,
  createRemove,
  createRenew,
  createReset,
  createRevoke,
  createRotate,
  createSubjectRevoke,
  didFor,
  didFromInception,
  provideControllerIdentity,
  verifyEpochSignature,
  withControllerIdentity,
} from '../src/index.js'
import { decodeKey } from '../src/keys.js'
import { chainHead } from './chain-head.js'
import { memberAuthorityKey, memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

const kept = vi.hoisted(() => ({
  nodes: [] as Array<Uint8Array>,
  seeds: [] as Array<Uint8Array>,
  keys: [] as Array<Uint8Array>,
  secrets: [] as Array<Uint8Array>,
  copies: [] as Array<Uint8Array>,
}))
vi.mock(import('@noble/hashes/hkdf.js'), async (original) => {
  const actual = await original()
  return {
    ...actual,
    hkdf: (...args: Parameters<typeof actual.hkdf>) => {
      const key = actual.hkdf(...args)
      kept.keys.push(key)
      return key
    },
  }
})
vi.mock(import('@noble/post-quantum/hybrid.js'), async (original) => {
  const actual = await original()
  const kem = actual.ml_kem768_x25519
  return {
    ...actual,
    ml_kem768_x25519: {
      ...kem,
      keygen: vi.fn((seed?: Uint8Array) => {
        const pair = kem.keygen(seed)
        kept.secrets.push(pair.secretKey)
        return pair
      }),
    },
  }
})
const master = HDKey.fromMasterSeed
const child = HDKey.prototype.deriveChild
function record(node: HDKey) {
  kept.nodes.push(node.privateKey, node.chainCode)
  return node
}
beforeEach(() => {
  for (const list of Object.values(kept)) list.length = 0
  vi.spyOn(HDKey, 'fromMasterSeed').mockImplementation((seed) => {
    kept.seeds.push(seed)
    return record(master(seed))
  })
  vi.spyOn(HDKey.prototype, 'deriveChild').mockImplementation(function (this: HDKey, index) {
    return record(child.call(this, index))
  })
  return () => vi.restoreAllMocks()
})

function wiped(keys: Array<Uint8Array>) {
  expect(keys.length).toBeGreaterThan(0)
  expect.soft(keys.every((key) => key.every((byte) => byte === 0))).toBe(true)
}
function checkDerived() {
  wiped(kept.nodes)
  wiped(kept.keys)
}
const failure = new Error('provider failed')
function provider(fail = false): CryptoProvider {
  return {
    ...nobleCrypto,
    async sign(params) {
      kept.copies.push(params.privateKey)
      return nobleCrypto.sign(params)
    },
    async signBatch(params) {
      for (const item of params.items) kept.copies.push(item.privateKey)
      if (fail) throw failure
      return nobleCrypto.signBatch(params)
    },
    async xwingDeriveKeyPair(params) {
      kept.copies.push(params.seed)
      if (!nobleCrypto.xwingDeriveKeyPair) throw new Error('missing provider')
      const pair = await nobleCrypto.xwingDeriveKeyPair(params)
      kept.copies.push(pair.secretKey)
      return pair
    },
    async xwingDecapsulate(params) {
      kept.copies.push(params.secretKey)
      if (fail) throw failure
      if (!nobleCrypto.xwingDecapsulate) throw new Error('missing provider')
      return nobleCrypto.xwingDecapsulate(params)
    },
  }
}
const root = { profile: 0, seed: new Uint8Array(32).fill(7) }
const inception = await createInception(root)
const did = didFromInception(inception.event)
const log = { chain: [inception], events: [] }
const head = await chainHead(did, log.chain)
const key = encodePublicKey(createSigningIdentity({ privateKey: new Uint8Array(32).fill(5) }))
const member = { key, did: memberDID(key), lease: 1800000000 }
const base = { did, head, parents: [head.epoch], add: 'A', signer: { root } }
const builds = {
  inception: (crypto: CryptoProvider) => createInception({ ...root, crypto }),
  rotate: (crypto: CryptoProvider) =>
    createRotate({
      ...root,
      crypto,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    }),
  reset: (crypto: CryptoProvider) => createReset({ ...root, crypto, gen: 1 }),
  subjectRevoke: (crypto: CryptoProvider) =>
    createSubjectRevoke({ ...root, ...log, did, subject: member.did, crypto }),
  add: (crypto: CryptoProvider) => createAdd({ ...base, ...root, member, crypto }),
  renew: (crypto: CryptoProvider) => createRenew({ ...base, lease: member.lease, crypto }),
  remove: (crypto: CryptoProvider) => createRemove({ ...base, crypto }),
  revoke: (crypto: CryptoProvider) => createRevoke({ ...base, target: member.did, crypto }),
}
for (const [name, build] of Object.entries(builds)) {
  test.each([false, true])(
    `${name} signing with a seed leaves no key bytes (provider failure %s)`,
    async (fail) => {
      const result = build(provider(fail))
      if (fail) await expect(result).rejects.toBe(failure)
      else {
        const signed = await result
        if ('e' in signed.event) {
          expect(
            await verifyEpochSignature({
              signed: { ...signed, event: signed.event },
              signer: { rootKeys: head.keys },
            }),
          ).toBe(true)
        } else {
          const entry = { ...signed, event: signed.event }
          await chainHead(did, entry.event.t === 'icp' ? [entry] : [inception, entry])
        }
      }
      expect(root.seed.every((byte) => byte === 7)).toBe(true)
      checkDerived()
      wiped(kept.copies)
      if (['inception', 'rotate', 'reset', 'subjectRevoke'].includes(name)) wiped(kept.secrets)
    },
  )
}
for (const buffer of [false, true]) {
  test.each([false, true])(
    `a caller key is not overwritten (Buffer ${buffer}, member %s)`,
    async (isMember) => {
      const input = isMember ? memberAuthorityPrivateKey(key) : root.seed
      const bytes = buffer ? Buffer.from(input) : new Uint8Array(input)
      const signer = isMember
        ? { member: { authorityPrivateKey: bytes, add: 'A' } }
        : { root: { profile: 0, seed: bytes } }
      for (const fail of [false, true, false]) {
        const result = createRemove({ ...base, signer, crypto: provider(fail) })
        if (fail) await expect(result).rejects.toBe(failure)
        else
          expect(
            await verifyEpochSignature({
              signed: await result,
              signer: isMember
                ? { memberAuthorityKey: memberAuthorityKey(member.did) }
                : { rootKeys: head.keys },
            }),
          ).toBe(true)
        expect(bytes.every((byte, i) => byte === input[i])).toBe(true)
      }
      wiped(kept.copies)
      if (!isMember) checkDerived()
    },
  )
}
test('didFor leaves no key bytes', () => {
  expect(didFor(root)).toBe(did)
  checkDerived()
  wiped(kept.secrets)
})
const resolver = createControllerResolver({ loadLog: async () => log })
const agreement = head.agreement[0]
if (!agreement) throw new Error('missing agreement')
const { cipherText: enc, sharedSecret } = xwing.encapsulate(
  decodeKey(agreement).publicKey,
  new Uint8Array(64).fill(6),
)
const request = { key: agreement, enc }
const params = { ...root, seed: Buffer.from(root.seed), log }
function checkLoan() {
  checkDerived()
  wiped(kept.secrets)
  wiped(kept.seeds)
  expect(params.seed.every((byte) => byte === 7)).toBe(true)
}
test.each([false, true])('a lent identity signs and then ends (use failure %s)', async (fail) => {
  let saved: ControllerIdentity | undefined
  const result = withControllerIdentity({
    ...params,
    crypto: provider(),
    async use(identity) {
      saved = identity
      const token = await identity.signToken({ payload: {} })
      expect(
        (await verifyToken({ token, keyPurpose: 'authority', methods: [resolver] })).payload.iss,
      ).toBe(did)
      if (fail) throw failure
      return 42
    },
  })
  if (fail) await expect(result).rejects.toBe(failure)
  else expect(await result).toBe(42)
  if (!saved) throw new Error('missing identity')
  await expect(saved.signToken({ payload: {} })).rejects.toThrow(/ended/)
  await expect(saved.decapsulate(request)).rejects.toThrow(/ended/)
  checkLoan()
  wiped(kept.copies)
})
test('a lent identity waits for signing and decapsulation and refuses later calls', async () => {
  const signing = Promise.withResolvers<void>()
  const opening = Promise.withResolvers<void>()
  const started = Promise.withResolvers<ControllerIdentity>()
  const crypto = provider()
  const sign = crypto.sign
  const decapsulate = crypto.xwingDecapsulate
  if (!decapsulate) throw new Error('missing provider')
  crypto.sign = async (args) => {
    crypto.sign = sign
    await signing.promise
    return sign(args)
  }
  crypto.xwingDecapsulate = async (args) => {
    crypto.xwingDecapsulate = decapsulate
    await opening.promise
    return decapsulate(args)
  }
  let pending: Promise<SignedToken> | undefined
  let secret: Promise<Uint8Array> | undefined
  let ended = false
  const loan = withControllerIdentity({
    ...params,
    crypto,
    async use(identity) {
      pending = identity.signToken({ payload: {} })
      secret = identity.decapsulate(request)
      started.resolve(identity)
    },
  }).then(() => {
    ended = true
  })
  const identity = await started.promise
  await Promise.resolve()
  try {
    await expect(identity.signToken({ payload: {} })).rejects.toThrow(/ended/)
    await expect(identity.decapsulate(request)).rejects.toThrow(/ended/)
    expect(ended).toBe(false)
    signing.resolve()
    if (!pending) throw new Error('missing token')
    const token = await pending
    expect(
      (await verifyToken({ token, keyPurpose: 'authority', methods: [resolver] })).payload.iss,
    ).toBe(did)
    expect(ended).toBe(false)
    expect(kept.seeds.some((seed) => seed.some(Boolean))).toBe(true)
  } finally {
    signing.resolve()
    opening.resolve()
    await loan
  }
  expect(await secret).toEqual(sharedSecret)
  checkLoan()
  wiped(kept.copies)
})
test('an ignored signing failure reaches the unhandled rejection event after the provider settles', async () => {
  const emit = process.emit
  let ignored: Promise<unknown> | undefined
  let reported = false
  vi.spyOn(process, 'emit').mockImplementation((...args) => {
    if (args[0] === 'unhandledRejection' && args[2] === ignored) {
      reported = args[1] === failure
      return true
    }
    return Reflect.apply(emit, process, args)
  })
  const gate = Promise.withResolvers<void>()
  const started = Promise.withResolvers<void>()
  const crypto = provider()
  crypto.sign = async () => {
    started.resolve()
    await gate.promise
    throw failure
  }
  const loan = withControllerIdentity({
    ...params,
    crypto,
    async use(identity) {
      ignored = identity.signToken({ payload: {} })
    },
  })
  await started.promise
  await new Promise<void>((resolve) => setImmediate(resolve))
  try {
    expect(kept.seeds.some((seed) => seed.some(Boolean))).toBe(true)
    expect(kept.keys.some((key) => key.some(Boolean))).toBe(true)
  } finally {
    gate.resolve()
  }
  await loan
  checkLoan()
  await new Promise<void>((resolve) => setImmediate(resolve))
  expect(reported).toBe(true)
})
function provide(seed: Uint8Array) {
  return provideControllerIdentity({
    profile: 0,
    entry: { keyID: 'seed', getAsync: async () => seed, provideAsync: async () => seed },
    logStore: createMemoryLogStore(),
  })
}
test.each([false, true])(
  'a stored seed can be cleared by its caller (Buffer %s)',
  async (buffer) => {
    const seed = buffer ? Buffer.from(root.seed) : new Uint8Array(root.seed)
    const identity = await provide(seed)
    seed.fill(0)
    expect(await identity.decapsulate(request)).toEqual(sharedSecret)
  },
)
test.each(['create', 'provide'])('%s keeps only the live authority key and seed', async (kind) => {
  const identity =
    kind === 'create' ? await createControllerIdentity(params) : await provide(params.seed)
  expect(kept.keys.filter((key) => key.some(Boolean))).toHaveLength(1)
  const token = await identity.signToken({ payload: {} })
  expect(
    (await verifyToken({ token, keyPurpose: 'authority', methods: [resolver] })).payload.iss,
  ).toBe(did)
  expect(await identity.decapsulate(request)).toEqual(sharedSecret)
})
test.each(['create', 'provide'])(
  '%s clears partial derivations and seed on failure',
  async (kind) => {
    vi.mocked(xwing.keygen).mockImplementationOnce(() => {
      throw failure
    })
    const result = kind === 'create' ? createControllerIdentity(params) : provide(params.seed)
    await expect(result).rejects.toBe(failure)
    checkDerived()
    wiped(kept.seeds)
    expect(params.seed.every((byte) => byte === 7)).toBe(true)
  },
)
test('a mismatched authority clears the copied seed and derived key', async () => {
  await expect(createControllerIdentity({ ...params, profile: 1 })).rejects.toThrow(/authority/)
  checkDerived()
  wiped(kept.seeds)
})
test.each([false, true])(
  'decapsulation leaves no key bytes (provider failure %s)',
  async (fail) => {
    await withControllerIdentity({
      ...params,
      crypto: provider(fail),
      async use(identity) {
        const result = identity.decapsulate(request)
        if (fail) await expect(result).rejects.toBe(failure)
        else expect((await result).every((byte, i) => byte === sharedSecret[i])).toBe(true)
        expect(kept.copies).toHaveLength(3)
        wiped(kept.copies)
      },
    })
    checkLoan()
  },
)
test('failure between signing and agreement leaves no key bytes', async () => {
  vi.mocked(xwing.keygen).mockImplementationOnce(() => {
    throw failure
  })
  await expect(
    withControllerIdentity({
      ...params,
      async use() {
        throw new Error('unexpected use')
      },
    }),
  ).rejects.toBe(failure)
  checkDerived()
  wiped(kept.seeds)
})
