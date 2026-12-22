import {
  DIDDocumentMissingError,
  documentDenied,
  encodePeer4,
  findMethodResolver,
  getPeer4ShortForm,
  isKeyDID,
  isPeer4DID,
  isPeerDID,
  validateMultiKeyDocument,
  validatePeer4LongForm,
} from '@kokuin/token'

import { CapabilityErrors } from './error-registry.js'
import type { DelegationChainOptions } from './types.js'

export const AUDIENCE_REVOKED = 'Invalid capability: audience is revoked by the subject'

export const DENY_SET_UNAVAILABLE =
  'Invalid capability: no resolver for the subject, so its deny set cannot be checked'

function carriesOwnKeys(did: string): boolean {
  return isKeyDID(did) || isPeerDID(did)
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
    throw CapabilityErrors.create('DENY_SET_UNAVAILABLE', {
      message: `${DENY_SET_UNAVAILABLE}: ${sub}`,
    })
  }
  const { resolveDenySet } = resolver
  if (resolveDenySet == null) {
    return
  }
  const denied = await resolveDenySet(sub)
  let documentDID = aud
  if (isPeer4DID(aud) && [...denied].some((entry) => entry.startsWith('#'))) {
    const shortForm = getPeer4ShortForm(aud)
    if (aud === shortForm) {
      const doc = (await options?.cache?.get(shortForm)) ?? (await options?.resolver?.(shortForm))
      if (doc == null) throw new DIDDocumentMissingError(shortForm)
      validateMultiKeyDocument(doc)
      const encoded = encodePeer4(doc)
      if (encoded.shortForm !== shortForm)
        throw new Error('DIDResolver: short form/doc hash mismatch')
      documentDID = encoded.longForm
      await options?.cache?.set({ shortForm, doc })
    } else {
      const { doc } = validatePeer4LongForm(aud)
      await options?.cache?.set({ shortForm, doc })
    }
  }
  if (documentDenied({ deny: denied, did: documentDID })) {
    throw CapabilityErrors.create('INVALID_CAPABILITY', { message: `${AUDIENCE_REVOKED}: ${aud}` })
  }
}
