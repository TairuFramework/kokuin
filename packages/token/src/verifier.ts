import {
  type CryptoProvider,
  isClassicalSigningAlg,
  isHybridSigningAlg,
  nobleCrypto,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
  type VerifyItem,
} from '@kokuin/crypto'
import { maybeYield } from '@sozai/async'

import { TokenErrors } from './error-registry.js'
import type { CryptoOptions, YieldOptions } from './identity.js'
import { assertSigningKeyPurpose, type SigningKeyPurpose } from './key-purpose.js'
import { memoizeVerifier } from './verified-memo.js'

/** @internal */
export type VerifierParams = { signature: Uint8Array; message: Uint8Array; publicKey: Uint8Array }

export type Verifier = (params: VerifierParams) => boolean | Promise<boolean>

/** @internal */
export type Verifiers = Partial<Record<SignatureAlgorithmName, Verifier>>

const providers = new WeakMap<CryptoProvider, Verifiers>()
const nonYieldingProviders = new WeakMap<CryptoProvider, Verifiers>()

type VerificationBatch = {
  items: Array<VerifyItem>
  yields: Array<Promise<void>>
  result: Promise<Array<boolean>>
}

function providerVerifiers(crypto: CryptoProvider, shouldYield = true): Verifiers {
  const pool = shouldYield ? providers : nonYieldingProviders
  let verifiers = pool.get(crypto)
  if (verifiers === undefined) {
    verifiers = {}
    let pending: VerificationBatch | undefined
    const enqueue = (item: VerifyItem): Promise<boolean> => {
      if (pending === undefined) {
        const items: Array<VerifyItem> = []
        const yields: Array<Promise<void>> = []
        const result = Promise.resolve().then(async () => {
          pending = undefined
          await Promise.all(yields)
          const first = items[0]
          if (items.length === 1 && first !== undefined) {
            return [
              await crypto.verify({
                alg: first.alg,
                signature: first.signature,
                message: first.message,
                publicKey: first.publicKey,
              }),
            ]
          }
          return crypto.verifyBatch(items)
        })
        pending = { items, yields, result }
      }
      const index = pending.items.length
      pending.items.push(item)
      if (shouldYield) pending.yields.push(maybeYield())
      return pending.result.then((results) => results[index] === true)
    }
    for (const { name: alg } of signatureAlgorithms.descriptors) {
      verifiers[alg] = memoizeVerifier(alg, ({ signature, message, publicKey }) => {
        return enqueue({ alg, signature, message, publicKey })
      })
    }
    pool.set(crypto, verifiers)
  }
  return verifiers
}

/** @internal */
export const defaultVerifiers: Verifiers = providerVerifiers(nobleCrypto)

export type GetVerifierParams = {
  keyPurpose: SigningKeyPurpose
  algorithm: SignatureAlgorithmName
  algorithms?: SignatureAlgorithms
  verifiers?: Verifiers
} & CryptoOptions &
  YieldOptions

export function getVerifier({
  keyPurpose,
  verifiers = {},
  algorithm,
  algorithms = signatureAlgorithms,
  ...options
}: GetVerifierParams): Verifier {
  assertSigningKeyPurpose(keyPurpose)
  if (keyPurpose === 'write' && !isClassicalSigningAlg(algorithm, algorithms))
    throw new Error('Write payload requires a classical signature')
  if (keyPurpose === 'authority' && !isHybridSigningAlg(algorithm, algorithms))
    throw new Error('Authority payload requires a composite signature')
  if (algorithms.get(algorithm) == null)
    throw TokenErrors.create('UNSUPPORTED_ALGORITHM', {
      message: 'Unsupported signature algorithm',
    })
  const verifier =
    verifiers[algorithm] ??
    providerVerifiers(options.crypto ?? nobleCrypto, options.yield !== false)[algorithm]
  if (verifier == null)
    throw TokenErrors.create('UNSUPPORTED_ALGORITHM', {
      message: 'Unsupported signature algorithm',
    })
  return verifier
}
