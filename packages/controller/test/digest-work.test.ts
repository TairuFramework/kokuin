import * as token from '@kokuin/token'
import * as json from '@sozai/json'
import { beforeEach, expect, test, vi } from 'vitest'

import type { SignedEvent } from '../src/events.js'

vi.mock('@kokuin/token', async (importOriginal) => {
  const actual = await importOriginal<typeof token>()
  return { ...actual, multihashSHA256: vi.fn(actual.multihashSHA256) }
})

vi.mock('@sozai/json', async (importOriginal) => {
  const actual = await importOriginal<typeof json>()
  return { ...actual, canonicalize: vi.fn(actual.canonicalize) }
})

beforeEach(() => {
  vi.resetModules()
  vi.clearAllMocks()
})

test('hashes each canonical event body once across repeated chain copies', async () => {
  const { digestOf } = await import('../src/canonical.js')
  const chain = Array.from({ length: 8 }, (_, sequence) => ({
    t: 'rot',
    s: sequence,
    d: ['digest-work-chain'],
  }))
  const expected = chain.map((event) => digestOf(event))
  for (let pass = 0; pass < chain.length; pass++) {
    expect(structuredClone(chain).map((event) => digestOf(event))).toEqual(expected)
  }
  expect(token.multihashSHA256).toHaveBeenCalledTimes(chain.length)
})

test('rechecks nested mutations and canonicalizability before reusing a digest', async () => {
  const { digestOf, verifyDigest } = await import('../src/canonical.js')
  const event = { t: 'rot', s: 1, m: [{ key: 'digest-work-original' }] }
  const original = digestOf(event)
  const member = event.m[0]
  if (member === undefined) throw new Error('missing member')
  member.key = 'digest-work-mutated'
  const changed = digestOf(event)
  expect(changed).not.toBe(original)
  expect(verifyDigest({ value: event, digest: changed })).toBe(true)
  expect(verifyDigest({ value: event, digest: original })).toBe(false)
  event.s = Number.NaN
  expect(() => digestOf(event)).toThrow(/not canonicalizable/)
  expect(token.multihashSHA256).toHaveBeenCalledTimes(2)
})

test('hashes the exact canonical bytes when content differs or key order changes', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  const first = { t: 'rot', s: 2, d: ['digest-work-bytes'] }
  const reordered = { d: first.d, s: first.s, t: first.t }
  const expected = digestOf(first)
  expect(digestOf(reordered)).toBe(expected)
  expect(token.multihashSHA256).toHaveBeenCalledExactlyOnceWith(canonicalBytes(first))
  expect(digestOf({ ...first, s: 3 })).not.toBe(expected)
  expect(token.multihashSHA256).toHaveBeenCalledTimes(2)
})

test('repeated signed chain folds hash each event body only once', async () => {
  const { canonicalBytes } = await import('../src/canonical.js')
  const { createInception, createRotate, didFromInception } = await import('../src/events.js')
  const { foldLog } = await import('../src/fold.js')
  const seed = new Uint8Array(32).fill(41)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const chain: Array<SignedEvent> = [inception]
  for (let sequence = 1; sequence < 8; sequence++) {
    const prior = chain.at(-1)
    if (prior === undefined) throw new Error('missing prior')
    chain.push(
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: prior.event,
        snapshot: { members: [], deny: [] },
      }),
    )
  }
  for (let pass = 0; pass < chain.length; pass++) {
    const folded = await foldLog({ did, input: { chain: structuredClone(chain), events: [] } })
    expect(folded.ok).toBe(true)
  }
  const decoder = new TextDecoder()
  const hashed = vi.mocked(token.multihashSHA256).mock.calls.map(([bytes]) => decoder.decode(bytes))
  for (const { event } of chain) {
    const body = decoder.decode(canonicalBytes(event))
    expect(hashed.filter((value) => value === body)).toHaveLength(1)
  }
}, 10_000)

test('evicts old content when the digest cache reaches its entry bound', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  const first = { t: 'rot', a: 'digest-work-eviction', s: 0 }
  const expected = digestOf(first)
  for (let sequence = 1; sequence <= 64; sequence++) {
    digestOf({ ...first, s: sequence })
  }
  vi.mocked(token.multihashSHA256).mockClear()
  expect(digestOf(first)).toBe(expected)
  expect(token.multihashSHA256).toHaveBeenCalledExactlyOnceWith(canonicalBytes(first))
})

test('evicts the oldest key when retained canonical characters exceed the budget', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  const first = 'a'.repeat(2.5 * 1024 * 1024 - 2)
  const second = 'b'.repeat(2.5 * 1024 * 1024 - 2)
  const expected = digestOf(first)
  const retained = digestOf(second)
  digestOf('c')
  vi.mocked(token.multihashSHA256).mockClear()
  expect(digestOf(second)).toBe(retained)
  expect(token.multihashSHA256).not.toHaveBeenCalled()
  expect(digestOf(first)).toBe(expected)
  expect(token.multihashSHA256).toHaveBeenCalledExactlyOnceWith(canonicalBytes(first))
})

test('rehashes oversized canonical input without evicting retained content', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  const resident = { stable: true }
  const retained = digestOf(resident)
  const oversized = 'a'.repeat(5 * 1024 * 1024 - 1)
  const expected = digestOf(oversized)
  vi.mocked(token.multihashSHA256).mockClear()
  expect(digestOf(oversized)).toBe(expected)
  expect(digestOf(oversized)).toBe(expected)
  expect(digestOf(resident)).toBe(retained)
  expect(token.multihashSHA256).toHaveBeenCalledTimes(2)
  expect(token.multihashSHA256).toHaveBeenNthCalledWith(1, canonicalBytes(oversized))
  expect(token.multihashSHA256).toHaveBeenNthCalledWith(2, canonicalBytes(oversized))
}, 10_000)

test('promotes cache hits before evicting the least recently used key', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  const first = { sequence: 0 }
  const second = { sequence: 1 }
  const expected = digestOf(first)
  for (let sequence = 1; sequence < 64; sequence++) {
    digestOf({ sequence })
  }
  expect(digestOf(first)).toBe(expected)
  digestOf({ sequence: 64 })
  vi.mocked(token.multihashSHA256).mockClear()
  expect(digestOf(first)).toBe(expected)
  expect(token.multihashSHA256).not.toHaveBeenCalled()
  digestOf(second)
  expect(token.multihashSHA256).toHaveBeenCalledExactlyOnceWith(canonicalBytes(second))
})

test('rejects an undefined canonicalisation result before encoding or hashing', async () => {
  const { canonicalBytes, digestOf } = await import('../src/canonical.js')
  vi.mocked(json.canonicalize).mockReturnValueOnce(undefined)
  expect(() => canonicalBytes({ value: true })).toThrow(/Canonicalization.*undefined/)
  vi.mocked(json.canonicalize).mockReturnValueOnce(undefined)
  expect(() => digestOf({ value: true })).toThrow(/Canonicalization.*undefined/)
  expect(token.multihashSHA256).not.toHaveBeenCalled()
})
