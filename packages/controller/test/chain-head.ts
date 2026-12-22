import type { SignedEvent } from '../src/events.js'
import { foldLog, type KeyState } from '../src/fold.js'

export async function chainHead(did: string, chain: Array<SignedEvent>): Promise<KeyState> {
  const result = await foldLog({ did, input: { chain, events: [] } })
  if (!result.ok) throw new Error(result.reason)
  return result.head
}
