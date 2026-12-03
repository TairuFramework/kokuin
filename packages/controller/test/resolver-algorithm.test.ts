import { expect, test } from 'vitest'

import { createInception, didFromInception } from '../src/events.js'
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
  expect(await resolver.resolve({ did, header: {} })).toEqual(decodeKey(encoded))
})
