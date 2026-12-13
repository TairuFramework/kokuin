import { readFileSync } from 'node:fs'
import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { expect, test } from 'vitest'

import { foldEpochDetailed } from '../src/epoch.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'
import { createMemoryLogStore } from '../src/history.js'
import { type ControllerLog, digestControllerLog, isControllerLog, mergeLogs } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'
import { resolveBranches } from '../src/supersede.js'

const fixture: { did: string; log: ControllerLog; paths: Array<Array<string | number>> } =
  JSON.parse(readFileSync(new URL('./unknown-fields.json', import.meta.url), 'utf8'))

test('the shared wire fixture folds with optional snapshot fields absent', async () => {
  expect(isControllerLog(fixture.log)).toBe(true)
  expect((await foldLog({ did: fixture.did, input: fixture.log })).ok).toBe(true)
})

test.each(fixture.paths.map((path) => ({ path, name: path.join('.') || 'log' })))(
  'refuses an unknown field in $name at log admission',
  async ({ path }) => {
    const log = structuredClone(fixture.log)
    let target: unknown = log
    for (const key of path) target = (target as Record<string | number, unknown>)[key]
    Object.assign(target as object, { unknown: true })
    expect(isControllerLog(log)).toBe(false)
    await expect(mergeLogs({ did: fixture.did, left: log, right: fixture.log })).rejects.toThrow(
      'malformed log',
    )
    const store = createMemoryLogStore()
    await expect(store.merge({ did: fixture.did, update: async () => log })).rejects.toThrow(
      /^malformed log$/,
    )
    expect(await store.get(fixture.did)).toBeUndefined()
    await store.merge({
      did: fixture.did,
      update: async (current) => {
        expect(current).toBeUndefined()
        return fixture.log
      },
    })
    await expect(store.merge({ did: fixture.did, update: async () => log })).rejects.toThrow(
      /^malformed log$/,
    )
    expect(await store.get(fixture.did)).toEqual(fixture.log)
    if (path[0] === 'chain') {
      expect((await resolveBranches({ did: fixture.did, chains: [log.chain] })).ok).toBe(false)
    }
    if (path[0] === 'events') {
      const chain = await foldLog({ did: fixture.did, input: { chain: log.chain, events: [] } })
      if (!chain.ok) throw new Error(chain.reason)
      for (const foldScope of [undefined, new ControllerFoldScope()]) {
        for (const trusted of [false, true]) {
          expect(
            await foldEpochDetailed({
              did: fixture.did,
              chainStates: chain.states,
              events: trusted ? [] : log.events,
              trusted: trusted ? log.events : undefined,
              foldScope,
            }),
          ).toEqual({ ok: false, reason: 'malformed log' })
        }
      }
    }
    for (const foldScope of [undefined, new ControllerFoldScope()]) {
      expect(await foldLog({ did: fixture.did, input: log, foldScope })).toEqual({
        ok: false,
        reason: 'malformed log',
        index: 0,
      })
      for (const loaded of [log, digestControllerLog(log)]) {
        const resolver = createControllerResolver({ loadLog: async () => loaded, foldScope })
        await expect(resolver.resolveDenySet?.(fixture.did)).rejects.toThrow(
          `Controller resolver: invalid log for ${fixture.did}: malformed log at event 0`,
        )
      }
    }
  },
)

test('memory merge refuses an unchanged result mutated by its callback', async () => {
  const store = createMemoryLogStore()
  await store.merge({ did: fixture.did, update: async () => structuredClone(fixture.log) })
  await expect(
    store.merge({
      did: fixture.did,
      update: async (current) => {
        if (current === undefined) throw new Error('expected stored log')
        Object.assign(current.chain[0] ?? {}, { unknown: true })
        return current
      },
    }),
  ).rejects.toThrow(/^malformed log$/)
})

test('supersede returns the verified snapshot when a deferred verifier mutates the original wrapper', async () => {
  const log = structuredClone(fixture.log)
  const verified = structuredClone(log.chain)
  const gate = Promise.withResolvers<void>()
  let mutated = false
  const crypto: CryptoProvider = {
    ...nobleCrypto,
    async verifyBatch(items) {
      await gate.promise
      if (!mutated) {
        Object.assign(log.chain[0] ?? {}, { unknown: true })
        mutated = true
      }
      return await nobleCrypto.verifyBatch(items)
    },
  }
  const pending = resolveBranches({ did: fixture.did, chains: [log.chain], crypto })
  gate.resolve()
  const result = await pending
  expect(mutated).toBe(true)
  expect(isControllerLog(log)).toBe(false)
  expect(result.ok).toBe(true)
  if (!result.ok) throw new Error(result.failure)
  expect(result.winner).not.toBe(log.chain)
  expect(result.winner).toEqual(verified)
  expect(isControllerLog({ chain: result.winner, events: [] })).toBe(true)
  expect(
    (await foldLog({ did: fixture.did, input: { chain: result.winner, events: [] } })).ok,
  ).toBe(true)
})
