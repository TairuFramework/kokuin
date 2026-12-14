import { decodeSignedToken, type PayloadType, type SignedToken } from '@kokuin/token'

export function capabilityPayloadType(token: string | SignedToken): PayloadType {
  const { payload } = typeof token === 'string' ? decodeSignedToken(token) : token
  if (payload.iss.startsWith('did:kokuin:')) return 'controller'
  return payload.mbr == null ? 'leaf-cap' : 'member-grant'
}
