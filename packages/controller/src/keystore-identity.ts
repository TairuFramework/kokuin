import type { CryptoOptions, KeyEntry } from '@kokuin/token'

import { createInception, didFor } from './events.js'
import type { LogStore } from './history.js'
import { type ControllerIdentity, createControllerIdentity } from './identity.js'

export type ProvideControllerIdentityParams = CryptoOptions & {
  entry: KeyEntry<Uint8Array>
  profile: number
  logStore: LogStore
}

export async function provideControllerIdentity({
  entry,
  profile,
  logStore,
  crypto,
}: ProvideControllerIdentityParams): Promise<ControllerIdentity> {
  const seed = (await entry.provideAsync()).slice()
  const did = didFor({ seed, profile })
  let log = await logStore.get(did)
  if (log == null || log.chain.length === 0) {
    const inception = [await createInception({ seed, profile, crypto })]
    log = await logStore.merge({
      did,
      update: async (current) => {
        return current != null && current.chain.length > 0
          ? current
          : { chain: inception, events: [] }
      },
    })
  }
  return await createControllerIdentity({ seed, profile, log, crypto })
}
