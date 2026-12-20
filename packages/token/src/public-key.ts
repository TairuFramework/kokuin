import { agreementAlgorithms, signatureAlgorithms } from '@kokuin/crypto'
import { concatBytes } from '@sozai/bytes'

import { encodeMultibase } from './multibase.js'

export type EncodePublicKeyParams = { publicKey: Uint8Array; alg: string }

export function encodePublicKey({ alg, publicKey }: EncodePublicKeyParams): string {
  const descriptor = signatureAlgorithms.get(alg) ?? agreementAlgorithms.get(alg)
  if (descriptor === undefined) throw new Error(`Unrecognised key algorithm: ${alg}`)
  return encodeMultibase(concatBytes([descriptor.multicodec, publicKey]))
}
