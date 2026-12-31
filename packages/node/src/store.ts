import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import { createTracer, KokuinAttributeKeys, KokuinSpanNames } from '@kokuin/otel'
import {
  createSigningIdentity,
  type IdentityProvider,
  type KeyStore,
  type SigningIdentity,
} from '@kokuin/token'
import { type Credential, findCredentials, findCredentialsAsync } from '@napi-rs/keyring'
import { getLogger } from '@sozai/log'
import { withSpan, withSyncSpan } from '@sozai/otel'

import { NodeKeyEntry } from './entry.js'

const tracer = createTracer('keystore.node')
const logger = getLogger(['kokuin', 'node'])

export type NodeKeyStoreParams = {
  crypto?: CryptoProvider
  service: string
  lockPath?: string
}

export class NodeKeyStore
  implements KeyStore<Uint8Array, NodeKeyEntry>, IdentityProvider<SigningIdentity>
{
  static #byService: Record<string, NodeKeyStore> = Object.create(null)

  static open(params: NodeKeyStoreParams): NodeKeyStore {
    const { service, lockPath } = params
    const cached = NodeKeyStore.#byService[service]
    if (cached == null) {
      NodeKeyStore.#byService[service] = new NodeKeyStore(params)
      return NodeKeyStore.#byService[service]
    }
    if (lockPath != null && lockPath !== cached.#lockPath) {
      throw new Error(
        `NodeKeyStore.open('${service}') was already opened with lockPath: ` +
          `${String(cached.#lockPath)}; cannot reopen with conflicting lockPath: ${lockPath}.`,
      )
    }
    if ((params.crypto ?? nobleCrypto) !== cached.#crypto) {
      throw new Error('Cannot reopen a keystore with conflicting crypto provider')
    }
    return cached
  }

  #crypto: CryptoProvider
  #entries: Record<string, NodeKeyEntry> = Object.create(null)
  #lockPath?: string
  #service: string

  constructor(params: NodeKeyStoreParams) {
    this.#crypto = params.crypto ?? nobleCrypto
    this.#service = params.service
    this.#lockPath = params.lockPath
  }

  #toEntry(credential: Credential): NodeKeyEntry {
    const existing = this.#entries[credential.account]
    if (existing !== undefined) {
      return existing
    }
    const entry = new NodeKeyEntry({
      service: this.#service,
      keyID: credential.account,
      encoded: credential.password,
      lockPath: this.#lockPath,
    })
    this.#entries[credential.account] = entry
    return entry
  }

  list(): Array<NodeKeyEntry> {
    return findCredentials(this.#service).map((credential) => this.#toEntry(credential))
  }

  async listAsync(): Promise<Array<NodeKeyEntry>> {
    const credentials = await findCredentialsAsync(this.#service)
    return credentials.map((credential) => this.#toEntry(credential))
  }

  entry(keyID: string): NodeKeyEntry {
    this.#entries[keyID] ??= new NodeKeyEntry({
      service: this.#service,
      keyID,
      lockPath: this.#lockPath,
    })
    return this.#entries[keyID]
  }

  async provideIdentity(keyID: string): Promise<SigningIdentity> {
    return withSpan({
      tracer,
      name: KokuinSpanNames.KEYSTORE_GET_OR_CREATE,
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'node' } },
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
      options: { attributes: { [KokuinAttributeKeys.KEYSTORE_STORE_TYPE]: 'node' } },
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
