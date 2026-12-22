import { signatureAlgorithms } from '@kokuin/crypto'
import { encodeMultibase, type ResolvedSigningKey, TokenErrors } from '@kokuin/token'
import { concatBytes } from '@sozai/bytes'

import type { ConfirmationClaim } from './types.js'

export function audienceConfirmation(key: ResolvedSigningKey): ConfirmationClaim {
  const codec = signatureAlgorithms.get(key.alg)?.multicodec
  if (codec == null)
    throw TokenErrors.create('UNSUPPORTED_ALGORITHM', {
      message: 'Unsupported signature algorithm',
    })
  const bytes = concatBytes([codec, key.publicKey])
  return { kid: encodeMultibase(bytes) }
}
