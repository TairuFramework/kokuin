import {
  type CryptoProvider,
  nobleCrypto,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
  type VerifyItem,
} from '@kokuin/crypto'
import { maybeYield } from '@sozai/async'

import type { CryptoOptions, YieldOptions } from './identity.js'
import { memoizeVerifier } from './verified-memo.js'

/** @internal */
export type VerifierParams = { signature: Uint8Array; message: Uint8Array; publicKey: Uint8Array }

export type Verifier = (params: VerifierParams) => boolean | Promise<boolean>

/** @internal */
export type Verifiers = Partial<Record<SignatureAlgorithmName, Verifier>>

const providers = new WeakMap<CryptoProvider, Verifiers>()
// Separate batches so disabled calls never wait for another caller's cooperative yield.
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
          // Seal at this microtask, before waiting: later misses form another group.
          pending = undefined
          // Enqueue before yielding so macrotask yields cannot split an admitted group.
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

/** Custom overrides own their algorithm's policy and bypass the signature memo. */
export type GetVerifierParams = {
  algorithm: SignatureAlgorithmName
  algorithms?: SignatureAlgorithms
  verifiers?: Verifiers
} & CryptoOptions &
  YieldOptions

export function getVerifier({
  verifiers = {},
  algorithm,
  algorithms = signatureAlgorithms,
  ...options
}: GetVerifierParams): Verifier {
  if (algorithms.get(algorithm) == null) throw new Error('Unsupported signature algorithm')
  const verifier =
    verifiers[algorithm] ??
    providerVerifiers(options.crypto ?? nobleCrypto, options.yield !== false)[algorithm]
  if (verifier == null) throw new Error('Unsupported signature algorithm')
  return verifier
}
