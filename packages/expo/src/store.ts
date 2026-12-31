import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import {
  createSigningIdentity,
  type IdentityProvider,
  type KeyStore,
  type SigningIdentity,
} from '@kokuin/token'
import { getLogger } from '@sozai/log'
import { withSpan, withSyncSpan } from '@sozai/otel'

import { ExpoKeyEntry, type StoreEntryOptions } from './entry.js'

export type ExpoKeyStoreParams = StoreEntryOptions & { crypto?: CryptoProvider }

const tracer = createTracer('keystore.expo')
const logger = getLogger(['kokuin', 'expo'])

export class ExpoKeyStore
  implements KeyStore<Uint8Array, ExpoKeyEntry>, IdentityProvider<SigningIdentity>
{
  static #default?: ExpoKeyStore

  static open(options?: StoreEntryOptions & { crypto?: CryptoProvider }): ExpoKeyStore {
    ExpoKeyStore.#default ??= new ExpoKeyStore(options)
    if ((options?.crypto ?? nobleCrypto) !== ExpoKeyStore.#default.#crypto) {
      throw new Error('Cannot reopen a keystore with conflicting crypto provider')
    }
    return ExpoKeyStore.#default
  }

  #crypto: CryptoProvider
  #entries: Record<string, ExpoKeyEntry> = Object.create(null)
  #options?: StoreEntryOptions

  constructor(options?: ExpoKeyStoreParams) {
    const { crypto, ...entryOptions } = options ?? {}
    this.#crypto = crypto ?? nobleCrypto
    this.#options = options === undefined ? undefined : entryOptions
  }

  entry(keyID: string): ExpoKeyEntry {
    this.#entries[keyID] ??= new ExpoKeyEntry({ ...this.#options, keyID })
    return this.#entries[keyID]
  }

  async provideIdentity(keyID: string): Promise<SigningIdentity> {
    return withSpan({
      tracer,
      name: KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'expo' } },
      fn: async (span) => {
        const entry = this.entry(keyID)
        const existing = await entry.getAsync()
        const privateKey = existing ?? (await entry.provideAsync())
        const identity = createSigningIdentity({ privateKey, crypto: this.#crypto })
        span.setAttribute(KokuinAttributeKeys.AUTH_DID, identity.id)
        span.setAttribute(KokuinAttributeKeys.KEYSTORE_KEY_CREATED, existing == null)
        if (existing == null) {
          logger.info('New identity generated: {did}', { did: identity.id })
        }
        return identity
      },
    })
  }

  provideIdentitySync(keyID: string): SigningIdentity {
    return withSyncSpan({
      tracer,
      name: KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'expo' } },
      fn: (span) => {
        const entry = this.entry(keyID)
        const existing = entry.get()
        const privateKey = existing ?? entry.provide()
        const identity = createSigningIdentity({ privateKey, crypto: this.#crypto })
        span.setAttribute(KokuinAttributeKeys.AUTH_DID, identity.id)
        span.setAttribute(KokuinAttributeKeys.KEYSTORE_KEY_CREATED, existing == null)
        if (existing == null) {
          logger.info('New identity generated: {did}', { did: identity.id })
        }
        return identity
      },
    })
  }
}
