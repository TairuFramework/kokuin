import { LRUCache } from '@sozai/cache'

import { assertDocWithinMaxSize, type DIDDoc, encodePeer4, isDeviceDID } from './peer4.js'

export type DIDResolver = (did: string) => DIDDoc | undefined | Promise<DIDDoc | undefined>

export type DIDCacheSetParams = { shortForm: string; doc: DIDDoc }

export type DIDCacheGet = (shortForm: string) => DIDDoc | undefined | Promise<DIDDoc | undefined>
export type DIDCacheSet = (params: DIDCacheSetParams) => void | Promise<void>

export type DIDCache = {
  get: DIDCacheGet
  set: DIDCacheSet
}

export type CreateInMemoryDIDCacheOptions = {
  maxEntries?: number
}

const DEFAULT_MAX_ENTRIES = 10_000

export function createInMemoryDIDCache(options: CreateInMemoryDIDCacheOptions = {}): DIDCache {
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES
  if (maxEntries < 1) {
    throw new Error('DIDCache: maxEntries must be at least 1')
  }
  const docs = new LRUCache<string, DIDDoc>({ maxEntries })

  return {
    get(shortForm) {
      const doc = docs.get(shortForm)
      return doc === undefined ? undefined : structuredClone(doc)
    },
    set({ shortForm, doc }) {
      if (!isDeviceDID(shortForm)) {
        return Promise.reject(new Error('DIDCache: short form must be a did:peer:4 identifier'))
      }
      try {
        assertDocWithinMaxSize(doc)
      } catch (err) {
        return Promise.reject(err)
      }
      const copy = structuredClone(doc)
      const expected = encodePeer4(copy).shortForm
      if (expected !== shortForm) {
        return Promise.reject(new Error('DIDCache: short form/doc hash mismatch'))
      }
      docs.set(shortForm, copy)
      return Promise.resolve()
    },
  }
}
