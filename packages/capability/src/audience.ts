import { findMethodResolver, normalizeDID } from '@kokuin/token'

import type { DelegationChainOptions } from './types.js'

export const AUDIENCE_REVOKED = 'Invalid capability: audience is revoked by the subject'

export const DENY_SET_UNAVAILABLE =
  'Invalid capability: no resolver for the subject, so its deny set cannot be checked'

function carriesOwnKeys(did: string): boolean {
  return did.startsWith('did:key:') || did.startsWith('did:peer:')
}

export async function assertAudienceNotRevoked(
  payload: { sub?: unknown; aud?: unknown },
  options?: DelegationChainOptions,
): Promise<void> {
  const { sub, aud } = payload
  if (typeof sub !== 'string' || typeof aud !== 'string') {
    return
  }
  const resolver =
    options?.methods == null
      ? undefined
      : findMethodResolver({ registry: options.methods, did: sub })
  if (resolver == null) {
    if (carriesOwnKeys(sub)) {
      return
    }
    throw new Error(`${DENY_SET_UNAVAILABLE}: ${sub}`)
  }
  const { resolveDenySet } = resolver
  if (resolveDenySet == null) {
    return
  }
  const denied = await resolveDenySet(sub)
  const canonicalDenied = new Set([...denied].map(normalizeDID))
  if (canonicalDenied.has(normalizeDID(aud))) {
    throw new Error(`${AUDIENCE_REVOKED}: ${aud}`)
  }
}
