import type { AgreementAlgorithmName, SignatureAlgorithmName } from '@kokuin/crypto'

export const CONTROLLER_SIGNING_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = ['EdDSA']
export const CONTROLLER_AGREEMENT_ALGORITHMS: ReadonlyArray<AgreementAlgorithmName> = ['X25519']
export const MEMBER_PIN_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = ['EdDSA']
