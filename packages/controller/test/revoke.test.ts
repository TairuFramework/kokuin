import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  isKeyTarget,
  KEY_TARGET_PREFIX,
  keyTarget,
  type SignedEvent,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'

const seed = new Uint8Array(32).fill(1)
const stolen = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'

async function setup() {
  const inception = await createInception({ seed, profile: 0 })
  return {
    inception,
    did: didFromInception(inception.event),
    priorDigest: digestOf(inception.event),
  }
}

describe('a key target', () => {
  test('a kid and a denial of the same key are the same string', async () => {
    const { inception } = await setup()
    for (const key of [...inception.event.k, ...inception.event.ka, stolen.slice(8)]) {
      expect(keyTarget(key)).toBe('#' + digestOf(key))
      expect(keyTarget(key)).toHaveLength(48)
      expect(isKeyTarget(keyTarget(key))).toBe(true)
    }
    expect(KEY_TARGET_PREFIX).toBe('#')
  })

  test('refuses a # denial that is not a key digest', () => {
    for (const target of [
      '',
      '#',
      '#zSomeRetiredKey',
      '#' + stolen.slice(8),
      stolen,
      '#z' + '1'.repeat(46),
      keyTarget(stolen) + 'x',
    ]) {
      expect(isKeyTarget(target), target).toBe(false)
    }
  })
})

test('creation refuses snapshots carrying malformed hash denials', async () => {
  const { inception, did } = await setup()
  for (const target of ['#', '#zSomeRetiredKey', '#' + inception.event.k[0]]) {
    const snapshot = { members: [], deny: [target] }
    await expect(
      createRotate({ seed, profile: 0, did, prior: inception.event, snapshot }),
    ).rejects.toThrow('malformed key denial')
    await expect(createReset({ seed, profile: 0, gen: 1, snapshot })).rejects.toThrow(
      'malformed key denial',
    )
  }
})

describe('the root chain carries no revoke', () => {
  test('a chain revoke, with or without a capability, does not fold', async () => {
    const { inception, did, priorDigest } = await setup()
    const revoke = { v: 1, t: 'rev', i: did, g: 0, s: 1, p: priorDigest, crit: true, x: stolen }
    for (const event of [revoke, { ...revoke, cap: 'x' }]) {
      const signed = { event, sigs: ['AAAA'] } as unknown as SignedEvent
      expect(await foldLog({ did, input: { chain: [inception, signed], events: [] } })).toEqual({
        ok: false,
        reason: 'unknown critical event type: rev',
        index: 1,
      })
    }
  })

  test('the chain revoke verifier and the async fold are gone', async () => {
    const controller = await import('../src/index.js')
    expect('verifyRevoke' in controller).toBe(false)
    expect('foldLogAsync' in controller).toBe(false)
    expect('resolveBranchesAsync' in controller).toBe(false)
    expect('createRevokeWithKey' in controller).toBe(false)
  })
})
