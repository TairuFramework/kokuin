import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import {
  createInception,
  didFromInception,
  KEY_TARGET_PREFIX,
  keyFromTarget,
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
  test('is spelled exactly the way a kid names a key', () => {
    const key = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
    expect(keyTarget(key)).toBe(`#${key}`)
    expect(KEY_TARGET_PREFIX).toBe('#')
  })

  test('round-trips, and reads a DID target back as no key at all', () => {
    const key = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
    expect(keyFromTarget(keyTarget(key))).toBe(key)
    expect(keyFromTarget(stolen)).toBeNull()
    expect(keyFromTarget('')).toBeNull()
  })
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
