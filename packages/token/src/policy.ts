import {
  createSignatureAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
} from '@kokuin/crypto'

export const DEVICE_WRITE_ALGORITHM = 'EdDSA'
export const DEVICE_AUTHORITY_ALGORITHM = 'ML-DSA-65-Ed25519'
export const DEVICE_AGREEMENT_ALGORITHM = 'X-Wing'

const didSigningNames = [DEVICE_WRITE_ALGORITHM, 'ES256'] as const

export type DIDSigningAlgorithm = (typeof didSigningNames)[number]
export const DID_SIGNING_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = didSigningNames
export const didSigningAlgorithms = createSignatureAlgorithms(
  SIGNATURE_ALGORITHM_DESCRIPTORS.filter(({ name }) => DID_SIGNING_ALGORITHMS.includes(name)),
)

export const MEMBER_PIN_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = [DEVICE_WRITE_ALGORITHM]
