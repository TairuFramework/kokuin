import type { CryptoOptions, KeyEntry } from '@kokuin/token'

import { DerivedKeys } from './derivation.js'
import { didFromInception, inceptionMaterial, signEvent } from './events.js'
import type { LogStore } from './history.js'
import { type ControllerIdentity, identityForState } from './identity.js'
import { CONTROLLER_SIGNING_ALGORITHM } from './policy.js'
import { currentState } from './state.js'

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
  const seed = new Uint8Array(await entry.provideAsync())
  const keys = new DerivedKeys()
  try {
    const material = inceptionMaterial({ seed, profile, keys })
    const did = didFromInception(material.event)
    let log = await logStore.get(did)
    if (log == null || log.chain.length === 0) {
      const inception = [
        {
          event: material.event,
          sigs: await signEvent(
            material.event,
            [{ alg: CONTROLLER_SIGNING_ALGORITHM, privateKey: material.current.privateKey }],
            { crypto },
          ),
        },
      ]
      log = await logStore.merge({
        did,
        update: async (current) => {
          return current != null && current.chain.length > 0
            ? current
            : { chain: inception, events: [] }
        },
      })
    }
    const state = await currentState({ did, log, context: 'Controller identity', crypto })
    return identityForState({
      seed,
      profile,
      did,
      state,
      crypto,
      keys,
      suppliedKeys:
        state.keyGen === 0 && state.keySeq === 0
          ? { authority: material.current, agreement: material.agreement }
          : state.keyGen === 0 && state.keySeq === 1
            ? { authority: material.next }
            : undefined,
    })
  } catch (error) {
    keys.wipe()
    seed.fill(0)
    throw error
  }
}
