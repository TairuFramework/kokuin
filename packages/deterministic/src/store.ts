import {
  type AgreementPathParams,
  type AgreementSeedSource,
  agreementPath,
  deriveKeyMaterial,
} from '@kokuin/controller'
import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import type { KeyStore } from '@kokuin/token'
import { createSigningIdentity, type IdentityProvider, type SigningIdentity } from '@kokuin/token'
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
    for (const value of [params.profile, params.gen, params.seq]) {
      if (!Number.isInteger(value) || value < 0 || value >= 0x80000000) {
        throw new Error('Invalid agreementPath index')
      }
    }
    return deriveKeyMaterial({ seed: this.#seed, path: agreementPath(params), alg: 'X-Wing' })
  }

  async provideIdentity(keyID: string): Promise<SigningIdentity> {
    return withSpan(
      tracer,
      KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'hd' } },
      async (span) => {
        const entry = this.entry(keyID)
        const privateKey = await entry.provideAsync()
        const identity = createSigningIdentity({ privateKey, crypto: this.#crypto })
        span.setAttribute(KokuinAttributeKeys.AUTH_DID, identity.id)
        logger.info('HD identity derived: {did}', { did: identity.id })
        return identity
      },
    )
  }
}
