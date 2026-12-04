import {
  type AgreementAlgorithmName,
  agreementAlgorithms,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { decodeMultibase, encodeMultibase } from '@kokuin/token'
import { concatBytes } from '@sozai/bytes'

import { CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS } from './policy.js'

export type KeyAlgorithm = SignatureAlgorithmName | AgreementAlgorithmName
export type TaggedKey = { alg: KeyAlgorithm; publicKey: Uint8Array }
export type EncodeKeyParams = { publicKey: Uint8Array; alg: KeyAlgorithm }

export function encodeKey({ alg, publicKey }: EncodeKeyParams): string {
  const descriptor = signatureAlgorithms.get(alg) ?? agreementAlgorithms.get(alg)
  if (descriptor === undefined) throw new Error(`Unrecognised key algorithm: ${alg}`)
  return encodeMultibase(concatBytes([descriptor.multicodec, publicKey]))
}

export type TryDecodeKeyInParams = {
  value: string
  signing: ReadonlyArray<SignatureAlgorithmName>
  agreement: ReadonlyArray<AgreementAlgorithmName>
  algorithms?: SignatureAlgorithms
}

type KeyDescriptor = {
  name: KeyAlgorithm
  multicodec: Uint8Array
  keyLength: number
  maxEncodedKey: number
}

type KeyPolicy = { descriptors: ReadonlyArray<KeyDescriptor>; maximum: number }
type KeyPolicyParams = {
  signing: ReadonlyArray<SignatureAlgorithmName>
  agreement: ReadonlyArray<AgreementAlgorithmName>
  algorithms?: SignatureAlgorithms
}

function createKeyPolicy({
  signing,
  agreement,
  algorithms = signatureAlgorithms,
}: KeyPolicyParams): KeyPolicy {
  const descriptors: Array<KeyDescriptor> = [
    ...signing.flatMap((alg) => {
      const descriptor = algorithms.get(alg)
      return descriptor === undefined ? [] : [{ ...descriptor, keyLength: descriptor.didKeyLength }]
    }),
    ...agreement.flatMap((alg) => {
      const descriptor = agreementAlgorithms.get(alg)
      return descriptor === undefined
        ? []
        : [{ ...descriptor, keyLength: descriptor.publicKeyLength }]
    }),
  ]
  const maximum = descriptors.reduce(
    (max, descriptor) => Math.max(max, descriptor.maxEncodedKey),
    0,
  )
  return { descriptors, maximum }
}

const CONTROLLER_KEY_POLICY = createKeyPolicy({
  signing: CONTROLLER_SIGNING_ALGORITHMS,
  agreement: CONTROLLER_AGREEMENT_ALGORITHMS,
})

export function tryDecodeKeyIn({
  value,
  signing,
  agreement,
  algorithms = signatureAlgorithms,
}: TryDecodeKeyInParams): TaggedKey | undefined {
  const policy =
    algorithms === signatureAlgorithms &&
    signing === CONTROLLER_SIGNING_ALGORITHMS &&
    agreement === CONTROLLER_AGREEMENT_ALGORITHMS
      ? CONTROLLER_KEY_POLICY
      : createKeyPolicy({ signing, agreement, algorithms })
  const { descriptors, maximum } = policy
  if (value.length > maximum) return undefined
  let bytes: Uint8Array
  try {
    bytes = decodeMultibase(value)
  } catch {
    return undefined
  }
  for (const { name, multicodec, keyLength } of descriptors) {
    if (
      bytes.length >= multicodec.length &&
      multicodec.every((byte, index) => bytes[index] === byte)
    ) {
      const publicKey = bytes.slice(multicodec.length)
      return publicKey.length === keyLength ? { alg: name, publicKey } : undefined
    }
  }
  return undefined
}

export function tryDecodeKey(value: string): TaggedKey | undefined {
  return tryDecodeKeyIn({
    value,
    signing: CONTROLLER_SIGNING_ALGORITHMS,
    agreement: CONTROLLER_AGREEMENT_ALGORITHMS,
  })
}

export function decodeKey(value: string): TaggedKey {
  const key = tryDecodeKey(value)
  if (key == null) {
    throw new Error(`Unrecognised key encoding: ${value}`)
  }
  return key
}
