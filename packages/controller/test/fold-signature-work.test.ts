import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { foldEpoch, TOO_MANY_FAILED_SIGNATURES } from '../src/epoch.js'
import { createAdd, createRenew, type EpochEvent } from '../src/epoch-events.js'
import { createInception, createRotate, didFromInception, type SignedEvent } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { MAX_FAILED_SIGNATURES } from '../src/limits.js'
import { createMember } from './member-fixture.js'

function countingCrypto() {
  const checks = { count: 0 }
  const crypto: CryptoProvider = {
    ...nobleCrypto,
    async verifyBatch(items) {
      checks.count += items.length
      return nobleCrypto.verifyBatch(items)
    },
  }
  return { crypto, checks }
}

const seed = new Uint8Array(32).fill(93)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const chain = [inception]
const initial = await foldLog({ did, input: { chain, events: [] } })
if (!initial.ok) throw new Error(initial.reason)
const head = initial.head
const member = await createMember(42)
const add = await createAdd({
  did,
  head,
  parents: [head.epoch],
  seed,
  profile: 0,
  member: { did: member.did, key: member.key, lease: 1000 },
})
const addDigest = digestOf(add.event)
const epoch: Array<SignedEvent<EpochEvent>> = [add]
for (let i = 0; i < 32; i++) {
  const prior = epoch.at(-1)
  if (prior == null) throw new Error('Missing prior')
  epoch.push(
    await createRenew({
      did,
      head,
      parents: [digestOf(prior.event)],
      signer: { root: { seed, profile: 0 } },
      add: addDigest,
      lease: 1001 + i,
    }),
  )
}
const rotations: Array<SignedEvent> = [inception]
for (let i = 0; i < 32; i++) {
  const prior = rotations.at(-1)
  if (prior == null) throw new Error('Missing prior')
  rotations.push(
    await createRotate({
      seed,
      profile: 0,
      did,
      prior: prior.event,
      snapshot: { members: [], deny: [] },
    }),
  )
}

for (const kind of ['epoch', 'chain'] as const) {
  test.each([4, 8, 16, 32])(
    `growing ${kind} verifies linearly: N=%i`,
    async (n) => {
      const { crypto, checks } = countingCrypto()
      const foldScope = new ControllerFoldScope()
      for (let i = kind === 'epoch' ? 1 : 0; i <= n; i++) {
        const input =
          kind === 'epoch'
            ? { chain, events: epoch.slice(0, i + 1) }
            : { chain: rotations.slice(0, i + 1), events: [] }
        const expected = await foldLog({ did, input })
        expect(expected.ok).toBe(true)
        if (expected.ok) {
          expect(expected.rejected).toBe(0)
          expect(expected.pending).toBe(0)
          expect(expected.applied).toHaveLength(kind === 'epoch' ? i + 1 : 0)
        }
        expect(await foldLog({ did, input, crypto, foldScope })).toEqual(expected)
      }
      console.log(`${kind} N=${n}: ${checks.count} signature checks`)
      expect(checks.count).toBeLessThanOrEqual(2 * (n + (kind === 'epoch' ? 2 : 1)))
    },
    10_000,
  )
}

const invalid = { ...add, sigs: [epoch[1]?.sigs[0] ?? ''] }

test.each([false, true])(
  'changed signatures remain independent, invalid first=%s',
  async (badFirst) => {
    const foldScope = new ControllerFoldScope()
    for (const signed of badFirst ? [invalid, add] : [add, invalid]) {
      const input = { chain, events: [signed] }
      const expected = await foldLog({ did, input })
      expect(expected.ok).toBe(true)
      if (!expected.ok) throw new Error(expected.reason)
      expect(expected.rejected).toBe(signed === invalid ? 1 : 0)
      expect(await foldLog({ did, input, foldScope })).toEqual(expected)
    }
  },
)

test('the same signature is checked against each signer key', async () => {
  const foldScope = new ControllerFoldScope()
  const { crypto, checks } = countingCrypto()
  const other = await createInception({ seed: new Uint8Array(32).fill(94), profile: 0 })
  for (const keys of [head.keys, other.event.k]) {
    const params = { did, chainStates: [{ ...head, keys }], events: [add], crypto }
    const expected = await foldEpoch({ ...params, crypto: nobleCrypto })
    expect(await foldEpoch({ ...params, foldScope })).toEqual(expected)
    expect(expected.ok && expected.rejected).toBe(keys === head.keys ? 0 : 1)
  }
  expect(checks.count).toBe(2)
})

test('remembered failures exhaust the budget at the same point', async () => {
  const foldScope = new ControllerFoldScope()
  const forgeries = Array.from({ length: MAX_FAILED_SIGNATURES + 1 }, (_, i) => ({
    ...invalid,
    event: { ...invalid.event, lease: 2000 + i },
  }))
  const { crypto, checks } = countingCrypto()
  for (const length of [1, MAX_FAILED_SIGNATURES, MAX_FAILED_SIGNATURES + 1]) {
    const input = { chain, events: forgeries.slice(0, length) }
    const expected = await foldLog({ did, input })
    expect(await foldLog({ did, input, foldScope, crypto })).toEqual(expected)
    if (length > MAX_FAILED_SIGNATURES) {
      expect(expected).toEqual({ ok: false, reason: TOO_MANY_FAILED_SIGNATURES, index: -1 })
    } else {
      expect(expected.ok && expected.rejected).toBe(length)
    }
  }
  expect(checks.count).toBe(MAX_FAILED_SIGNATURES + 2)
})

test('providers in the same scope do not share checks or verdicts', async () => {
  const foldScope = new ControllerFoldScope()
  const first = countingCrypto()
  const second = countingCrypto()
  second.crypto.verifyBatch = async (items) => {
    second.checks.count += items.length
    return items.map(() => false)
  }
  const input = { chain, events: [add] }
  expect((await foldLog({ did, input, foldScope, crypto: first.crypto })).ok).toBe(true)
  expect((await foldLog({ did, input, foldScope, crypto: second.crypto })).ok).toBe(false)
  expect(first.checks.count).toBe(2)
  expect(second.checks.count).toBe(1)
})

test.each(['epoch', 'chain'] as const)(
  'concurrent growing %s folds share in-flight checks',
  async (kind) => {
    const { crypto, checks } = countingCrypto()
    const foldScope = new ControllerFoldScope()
    const results = await Promise.all(
      [1, 2, 3].map((length) =>
        foldLog({
          did,
          input:
            kind === 'epoch'
              ? { chain, events: epoch.slice(0, length) }
              : { chain: rotations.slice(0, length + 1), events: [] },
          crypto,
          foldScope,
        }),
      ),
    )
    expect(results.every((result) => result.ok)).toBe(true)
    expect(checks.count).toBe(4)
  },
)

test('a throwing verification is retried', async () => {
  const { crypto, checks } = countingCrypto()
  const verify = crypto.verifyBatch
  let calls = 0
  crypto.verifyBatch = async (items) => {
    calls++
    if (calls === 2) {
      throw new Error('provider unavailable')
    }
    return verify(items)
  }
  const foldScope = new ControllerFoldScope()
  const input = { chain, events: [add] }
  await expect(foldLog({ did, input, crypto, foldScope })).rejects.toThrow('provider unavailable')
  expect((await foldLog({ did, input, crypto, foldScope })).ok).toBe(true)
  expect(checks.count).toBe(2)
})
