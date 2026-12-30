import { defineErrors } from '@sozai/error'

export const TokenErrors = defineErrors('KK', {
  TOKEN_EXPIRED: 'invalid',
  TOKEN_NOT_YET_VALID: 'invalid',
  INVALID_TOKEN: 'invalid',
  INVALID_PAYLOAD: 'invalid',
  INVALID_SIGNATURE: 'invalid',
  MISSING_SIGNATURE: 'invalid',
  UNSUPPORTED_TOKEN: 'invalid',
  UNSUPPORTED_ALGORITHM: 'invalid',
  INVALID_DID: 'invalid',
  KEY_NOT_FOUND: 'invalid',
  KEY_RELATIONSHIP_MISMATCH: 'invalid',
  ISSUER_KEY_NOT_FOUND: 'invalid',
  ISSUER_UNRESOLVABLE: 'invalid',
  ISSUER_RESOLUTION_FAILED: 'unavailable',
  DID_DOCUMENT_MISSING: 'conflict',
  MALFORMED_DOCUMENT: 'invalid',
  KEM_KEY_NOT_HELD: 'notFound',
})
