import {
  createSignatureAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
} from '@kokuin/crypto'

export const DID_SIGNING_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = ['EdDSA', 'ES256']

export const didSigningAlgorithms = createSignatureAlgorithms(
  SIGNATURE_ALGORITHM_DESCRIPTORS.filter(({ name }) => DID_SIGNING_ALGORITHMS.includes(name)),
)

export const MEMBER_PIN_ALGORITHMS: ReadonlyArray<SignatureAlgorithmName> = ['EdDSA']
