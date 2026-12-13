import { assertDocWithinMaxSize, type DIDDoc, encodePeer4, isPeer4 } from './peer4.js'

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
  const docs = new Map<string, DIDDoc>()

  function touch(shortForm: string, doc: DIDDoc): void {
    docs.delete(shortForm)
    docs.set(shortForm, doc)
  }

  return {
    get(shortForm) {
      const doc = docs.get(shortForm)
      if (doc != null) {
        touch(shortForm, doc)
      }
      return doc
    },
    set({ shortForm, doc }) {
      if (!isPeer4(shortForm)) {
        return Promise.reject(new Error('DIDCache: short form must be a did:peer:4 identifier'))
      }
      try {
        assertDocWithinMaxSize(doc)
      } catch (err) {
        return Promise.reject(err)
      }
      const expected = encodePeer4(doc).shortForm
      if (expected !== shortForm) {
        return Promise.reject(new Error('DIDCache: short form/doc hash mismatch'))
      }
      touch(shortForm, doc)
      while (docs.size > maxEntries) {
        const oldest = docs.keys().next().value
        if (oldest == null) break
        docs.delete(oldest)
      }
      return Promise.resolve()
    },
  }
}
