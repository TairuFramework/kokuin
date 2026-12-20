import {
  createSignatureAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
} from '@kokuin/crypto'

export const WRITE_KEY_ALGORITHM = 'EdDSA'
export const AUTHORITY_KEY_ALGORITHM = 'ML-DSA-65-Ed25519'
export const AGREEMENT_KEY_ALGORITHM = 'X-Wing'

const didSigningNames = [WRITE_KEY_ALGORITHM, 'ES256'] as const

export type DIDSigningAlgorithm = (typeof didSigningNames)[number]
export const DID_SIGNING_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = didSigningNames
export const didSigningAlgorithms = createSignatureAlgorithms(
  SIGNATURE_ALGORITHM_DESCRIPTORS.filter(({ name }) => DID_SIGNING_ALGORITHMS.includes(name)),
)

export const MEMBER_PIN_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = [WRITE_KEY_ALGORITHM]
