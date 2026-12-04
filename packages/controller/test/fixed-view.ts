import type { DIDMethodResolver } from '@kokuin/token'

import type { KeyState } from '../src/fold.js'
import { resolverOver } from '../src/state-resolver.js'

export function fixedViewResolver(
  did: string,
  states: Array<KeyState>,
  head: KeyState,
): DIDMethodResolver {
  return resolverOver(async (asked) => {
    if (asked !== did) {
      throw new Error(`Unknown DID: ${asked}`)
    }
    return { states, head }
  })
}
