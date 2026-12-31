import {
  type AgreementPathParams,
  type AgreementSeedSource,
  agreementPath,
  assertAgreementIndexes,
  deriveKeyMaterial,
} from '@kokuin/controller'
import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import type { KeyStore } from '@kokuin/token'
import {
  AGREEMENT_KEY_ALGORITHM,
  createSigningIdentity,
  type IdentityProvider,
  type SigningIdentity,
} from '@kokuin/token'
import { mnemonicToSeedSync } from '@scure/bip39'
import { getLogger } from '@sozai/log'
import { withSpan } from '@sozai/otel'

import { resolveDerivationPath } from './derivation.js'
import { HDKeyEntry } from './entry.js'

const DEFAULT_BASE_PATH = "44'/876'"
const tracer = createTracer('keystore.hd')
const logger = getLogger(['kokuin', 'deterministic'])

export type HDKeyStoreOptions = {
  crypto?: CryptoProvider
  basePath?: string
}

export type HDKeyStoreParams = { seed: Uint8Array } & HDKeyStoreOptions

export type HDKeyStoreFromMnemonicParams = { mnemonic: string } & HDKeyStoreOptions

export type HDKeyStoreFromSeedParams = HDKeyStoreParams

export class HDKeyStore
  implements
    KeyStore<Uint8Array, HDKeyEntry>,
    IdentityProvider<SigningIdentity>,
    AgreementSeedSource
{
  #seed: Uint8Array
  #basePath: string
  #crypto: CryptoProvider
  #entries: Record<string, HDKeyEntry> = Object.create(null)

  static fromMnemonic({ mnemonic, basePath, crypto }: HDKeyStoreFromMnemonicParams): HDKeyStore {
    const seed = mnemonicToSeedSync(mnemonic)
    return new HDKeyStore({ seed, basePath, crypto })
  }

  static fromSeed({ seed, basePath, crypto }: HDKeyStoreFromSeedParams): HDKeyStore {
    return new HDKeyStore({ seed, basePath, crypto })
  }

  constructor(params: HDKeyStoreParams) {
    this.#crypto = params.crypto ?? nobleCrypto
    this.#seed = params.seed
    this.#basePath = params.basePath ?? DEFAULT_BASE_PATH
  }

  entry(keyID: string): HDKeyEntry {
    this.#entries[keyID] ??= new HDKeyEntry({
      seed: this.#seed,
      keyID,
      path: resolveDerivationPath({ keyID, basePath: this.#basePath }),
    })
    return this.#entries[keyID]
  }

  async exportAgreementSeed(params: AgreementPathParams): Promise<Uint8Array> {
    assertAgreementIndexes(params)
    return deriveKeyMaterial({
      seed: this.#seed,
      path: agreementPath(params),
      alg: AGREEMENT_KEY_ALGORITHM,
    })
  }

  async provideIdentity(keyID: string): Promise<SigningIdentity> {
    return withSpan({
      tracer,
      name: KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'hd' } },
      fn: async (span) => {
        const entry = this.entry(keyID)
        const privateKey = await entry.provideAsync()
        const identity = createSigningIdentity({ privateKey, crypto: this.#crypto })
        span.setAttribute(KokuinAttributeKeys.AUTH_DID, identity.id)
        logger.info('HD identity derived: {did}', { did: identity.id })
        return identity
      },
    })
  }
}
