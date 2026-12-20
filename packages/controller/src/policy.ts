import type { AgreementAlgorithmName, SignatureAlgorithmName } from '@kokuin/crypto'

export const CONTROLLER_SIGNING_ALGORITHM = 'ML-DSA-65-Ed25519'
export const CONTROLLER_AGREEMENT_ALGORITHM = 'X-Wing'
export const CONTROLLER_SIGNING_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = [
  CONTROLLER_SIGNING_ALGORITHM,
]
export const CONTROLLER_AGREEMENT_ALGORITHMS: ReadonlyArray<AgreementAlgorithmName> = [
  CONTROLLER_AGREEMENT_ALGORITHM,
]
export { MEMBER_PIN_ALGORITHMS } from '@kokuin/token'
