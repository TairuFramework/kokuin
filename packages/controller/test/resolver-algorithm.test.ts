import { expect, test } from 'vitest'

import { createInception, createRotate, didFromInception, keyTarget } from '../src/events.js'
import { decodeKey } from '../src/keys.js'
import { createControllerResolver } from '../src/resolver.js'

const seed = new Uint8Array(32).fill(1)

test('resolves the algorithm and public key published under the controller policy', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
  const resolver = createControllerResolver({
    loadLog: async () => ({ chain: [icp], events: [] }),
  })
  const encoded = icp.event.k[0]
  if (encoded === undefined) throw new Error('Missing inception signing key')
  expect(
    await resolver.resolve({ did, header: { keyPurpose: 'authority', kid: keyTarget(encoded) } }),
  ).toEqual(decodeKey(encoded))
})

test('resolveAgreementKey returns the current X-Wing ka only', async () => {
  const icp = await createInception({ seed, profile: 0 })
  const did = didFromInception(icp.event)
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
  const encoded = rot.event.ka[0]
  if (encoded === undefined || resolver.resolveAgreementKey === undefined)
    throw new Error('Missing agreement key resolver')
  const keys = await resolver.resolveAgreementKey(did)
  expect(keys).toEqual([{ ...decodeKey(encoded), encoded }])
  expect(keys[0]?.alg).toBe('X-Wing')
  expect(keys[0]?.publicKey).toHaveLength(1216)
})
