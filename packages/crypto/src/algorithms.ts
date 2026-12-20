export type AlgorithmSecurity = 'classical' | 'post-quantum' | 'hybrid'
export type SignatureAlgorithmName = string
export type AgreementAlgorithmName = string

export type SignatureAlgorithmDescriptor = {
  security: AlgorithmSecurity
  name: SignatureAlgorithmName
  multicodec: Uint8Array
  privateKeyLength: number
  didKeyLength: number
  verifyKeyLengths: ReadonlyArray<number>
  signatureLength: number
  maxEncodedKey: number
  abiID: number
  signs: boolean
}

export type AgreementAlgorithmDescriptor = {
  security: AlgorithmSecurity
  name: AgreementAlgorithmName
  multicodec: Uint8Array
  publicKeyLength: number
  maxEncodedKey: number
}

export type SplitKey = { descriptor: SignatureAlgorithmDescriptor; publicKey: Uint8Array }

export type SignatureAlgorithms = {
  descriptors: ReadonlyArray<SignatureAlgorithmDescriptor>
  get(name: string): SignatureAlgorithmDescriptor | undefined
  splitMulticodec(bytes: Uint8Array): SplitKey | null
  maxEncodedKey: number
}

export type SplitAgreementKey = { descriptor: AgreementAlgorithmDescriptor; publicKey: Uint8Array }

export type AgreementAlgorithms = {
  descriptors: ReadonlyArray<AgreementAlgorithmDescriptor>
  get(name: string): AgreementAlgorithmDescriptor | undefined
  splitMulticodec(bytes: Uint8Array): SplitAgreementKey | null
  maxEncodedKey: number
}

type MulticodecDescriptor = { name: string; multicodec: Uint8Array; maxEncodedKey: number }

function startsWith(bytes: Uint8Array, prefix: Uint8Array): boolean {
  return bytes.length >= prefix.length && prefix.every((byte, index) => bytes[index] === byte)
}

function descriptorMap<TDescriptor extends MulticodecDescriptor>(
  descriptors: ReadonlyArray<TDescriptor>,
): Map<string, TDescriptor> {
  const byName = new Map<string, TDescriptor>()
  for (const descriptor of descriptors) {
    if (byName.has(descriptor.name)) throw new Error('Duplicate algorithm name')
    for (const previous of byName.values()) {
      if (
        startsWith(descriptor.multicodec, previous.multicodec) ||
        startsWith(previous.multicodec, descriptor.multicodec)
      ) {
        throw new Error('Overlapping multicodec prefix')
      }
    }
    byName.set(descriptor.name, descriptor)
  }
  return byName
}

export function createSignatureAlgorithms(
  descriptors: ReadonlyArray<SignatureAlgorithmDescriptor>,
): SignatureAlgorithms {
  const entries = Object.freeze(descriptors.slice())
  const byName = descriptorMap(entries)
  return {
    descriptors: entries,
    get: (name) => byName.get(name),
    splitMulticodec(bytes) {
      for (const descriptor of entries) {
        if (startsWith(bytes, descriptor.multicodec)) {
          return { descriptor, publicKey: bytes.subarray(descriptor.multicodec.length) }
        }
      }
      return null
    },
    maxEncodedKey: entries.reduce((max, descriptor) => Math.max(max, descriptor.maxEncodedKey), 0),
  }
}

export function createAgreementAlgorithms(
  descriptors: ReadonlyArray<AgreementAlgorithmDescriptor>,
): AgreementAlgorithms {
  const entries = Object.freeze(descriptors.slice())
  const byName = descriptorMap(entries)
  return {
    descriptors: entries,
    get: (name) => byName.get(name),
    splitMulticodec(bytes) {
      for (const descriptor of entries) {
        if (startsWith(bytes, descriptor.multicodec)) {
          const publicKey = bytes.subarray(descriptor.multicodec.length)
          return publicKey.length === descriptor.publicKeyLength ? { descriptor, publicKey } : null
        }
      }
      return null
    },
    maxEncodedKey: entries.reduce((max, descriptor) => Math.max(max, descriptor.maxEncodedKey), 0),
  }
}

export const SIGNATURE_ALGORITHM_DESCRIPTORS: ReadonlyArray<SignatureAlgorithmDescriptor> =
  Object.freeze([
    Object.freeze({
      name: 'ES256',
      security: 'classical',
      multicodec: new Uint8Array([0x80, 0x24]),
      privateKeyLength: 32,
      didKeyLength: 33,
      verifyKeyLengths: Object.freeze([33, 65]),
      signatureLength: 64,
      maxEncodedKey: 64,
      abiID: 2,
      signs: false,
    }),
    Object.freeze({
      name: 'EdDSA',
      security: 'classical',
      multicodec: new Uint8Array([0xed, 0x01]),
      privateKeyLength: 32,
      didKeyLength: 32,
      verifyKeyLengths: Object.freeze([32]),
      signatureLength: 64,
      maxEncodedKey: 64,
      abiID: 1,
      signs: true,
    }),
    Object.freeze({
      name: 'ML-DSA-65-Ed25519',
      security: 'hybrid',
      multicodec: new Uint8Array([0x82, 0x80, 0xc0, 0x01]),
      privateKeyLength: 64,
      didKeyLength: 1984,
      verifyKeyLengths: Object.freeze([1984]),
      signatureLength: 3373,
      maxEncodedKey: Math.ceil((1988 * Math.log(256)) / Math.log(58)) + 1,
      abiID: 3,
      signs: true,
    }),
  ])

const X_WING_PRIVATE_USE_MULTICODEC = new Uint8Array([0x81, 0x80, 0xc0, 0x01])

export const AGREEMENT_ALGORITHM_DESCRIPTORS: ReadonlyArray<AgreementAlgorithmDescriptor> =
  Object.freeze([
    Object.freeze({
      name: 'X-Wing',
      security: 'hybrid',
      multicodec: X_WING_PRIVATE_USE_MULTICODEC,
      publicKeyLength: 1216,
      maxEncodedKey: 1668,
    }),
  ])

descriptorMap([...SIGNATURE_ALGORITHM_DESCRIPTORS, ...AGREEMENT_ALGORITHM_DESCRIPTORS])

export const signatureAlgorithms = createSignatureAlgorithms(SIGNATURE_ALGORITHM_DESCRIPTORS)
export const agreementAlgorithms = createAgreementAlgorithms(AGREEMENT_ALGORITHM_DESCRIPTORS)

export function isClassicalSigningAlg(alg: string, algorithms?: SignatureAlgorithms): boolean {
  return (signatureAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'classical'
}

export function isPostQuantumSigningAlg(alg: string, algorithms?: SignatureAlgorithms): boolean {
  return (signatureAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'post-quantum'
}

export function isHybridSigningAlg(alg: string, algorithms?: SignatureAlgorithms): boolean {
  return (signatureAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'hybrid'
}

export function isClassicalAgreementAlg(alg: string, algorithms?: AgreementAlgorithms): boolean {
  return (agreementAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'classical'
}

export function isPostQuantumAgreementAlg(alg: string, algorithms?: AgreementAlgorithms): boolean {
  return (agreementAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'post-quantum'
}

export function isHybridAgreementAlg(alg: string, algorithms?: AgreementAlgorithms): boolean {
  return (agreementAlgorithms.get(alg) ?? algorithms?.get(alg))?.security === 'hybrid'
}
