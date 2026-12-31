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
import Store from 'electron-store'

import { ElectronKeyEntry } from './entry.js'
import type { KeyStorage } from './types.js'

type StoreValues = { keys: Record<string, string> }

const tracer = createTracer('keystore.electron')
const logger = getLogger(['kokuin', 'electron'])

export type ElectronKeyStoreParams = {
  crypto?: CryptoProvider
  name?: string
  allowInsecureStorage?: boolean
  lockPath?: string
}

export class ElectronKeyStore
  implements KeyStore<Uint8Array, ElectronKeyEntry>, IdentityProvider<SigningIdentity>
{
  static #byName: Record<string, ElectronKeyStore> = Object.create(null)

  static open(params?: ElectronKeyStoreParams): ElectronKeyStore {
    const name = params?.name ?? 'keystore'
    const cached = ElectronKeyStore.#byName[name]
    if (cached == null) {
      ElectronKeyStore.#byName[name] = new ElectronKeyStore(params)
      return ElectronKeyStore.#byName[name]
    }
    if (
      params?.allowInsecureStorage != null &&
      params.allowInsecureStorage !== cached.#allowInsecureStorage
    ) {
      throw new Error(
        `ElectronKeyStore.open('${name}') was already opened with allowInsecureStorage: ` +
          `${cached.#allowInsecureStorage}; cannot reopen with conflicting allowInsecureStorage: ` +
          `${params.allowInsecureStorage}.`,
      )
    }
    if (params?.lockPath != null && params.lockPath !== cached.#lockPath) {
      throw new Error(
        `ElectronKeyStore.open('${name}') was already opened with lockPath: ` +
          `${String(cached.#lockPath)}; cannot reopen with conflicting lockPath: ${params.lockPath}.`,
      )
    }
    if ((params?.crypto ?? nobleCrypto) !== cached.#crypto) {
      throw new Error('Cannot reopen a keystore with conflicting crypto provider')
    }
    return cached
  }

  #crypto: CryptoProvider
  #entries: Record<string, ElectronKeyEntry> = Object.create(null)
  #storage: KeyStorage
  #allowInsecureStorage: boolean
  #lockPath?: string

  constructor(params?: ElectronKeyStoreParams) {
    this.#crypto = params?.crypto ?? nobleCrypto
    this.#allowInsecureStorage = params?.allowInsecureStorage ?? false
    this.#lockPath = params?.lockPath
    const store = new Store<StoreValues>({
      name: params?.name ?? 'keystore',
      schema: {
        keys: {
          type: 'object',
          properties: {
            key: { type: 'string' },
          },
        },
      },
      defaults: {
        keys: {},
      },
    })
    this.#storage = {
      getKeys: () => Object.assign(Object.create(null), store.get('keys', {})),
      setKeys: (keys) => store.set('keys', { ...keys }),
    }
  }

  entry(keyID: string): ElectronKeyEntry {
    this.#entries[keyID] ??= new ElectronKeyEntry({
      storage: this.#storage,
      keyID,
      allowInsecureStorage: this.#allowInsecureStorage,
      lockPath: this.#lockPath,
    })
    return this.#entries[keyID]
  }

  async provideIdentity(keyID: string): Promise<SigningIdentity> {
    return withSpan({
      tracer,
      name: KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'electron' } },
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
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'electron' } },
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
