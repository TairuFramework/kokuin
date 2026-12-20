import type {
  MultiKeyIdentity,
  SignedToken,
  SigningIdentity,
  SigningIdentitySignTokenParams,
} from '@kokuin/token'
import { isControllerDID } from '@kokuin/token'

export type CapabilitySigner = Pick<SigningIdentity, 'id' | 'signToken'> &
  Partial<Pick<MultiKeyIdentity, 'signAuthorityToken'>>

export type SignAuthorityPayloadParams<Payload extends Record<string, unknown>> =
  SigningIdentitySignTokenParams<Payload> & { signer: CapabilitySigner }

export function signAuthorityPayload<Payload extends Record<string, unknown>>({
  signer,
  ...params
}: SignAuthorityPayloadParams<Payload>): Promise<SignedToken<Payload>> {
  if (isControllerDID(signer.id)) return signer.signToken(params)
  if (signer.signAuthorityToken == null) throw new Error('Signer has no authority key')
  return signer.signAuthorityToken(params)
}
