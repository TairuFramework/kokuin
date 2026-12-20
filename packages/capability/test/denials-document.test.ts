import { createControllerResolver, isControllerLog, keyTarget } from '@kokuin/controller'
import { createInMemoryDIDCache, type DIDCache, type DIDDoc, encodePeer4 } from '@kokuin/token'
import { expect, test } from 'vitest'

import documents from '../../token/test/fixtures/document-denials.json' with { type: 'json' }
import cases from '../../token/test/fixtures/short-form-denials.json' with { type: 'json' }
import { assertAudienceNotRevoked } from '../src/audience.js'

const peer = encodePeer4(documents.doc)
for (const item of cases.logs) {
  for (const context of cases.contexts) {
    test(`${item.name} ${item.source} short audience ${context}`, async () => {
      const log = item.log
      if (!isControllerLog(log)) throw new Error('Invalid shared controller log')
      const subject = createControllerResolver({ loadLog: async () => log })
      const cache = createInMemoryDIDCache()
      let resolutions = 0
      if (context === 'populated')
        await cache.set({ shortForm: peer.shortForm, doc: documents.doc })
      const options = {
        methods: [subject],
        cache,
        resolver:
          context === 'cold'
            ? async () => {
                resolutions++
                return documents.doc
              }
            : undefined,
      }
      if (context === 'long-then-short') {
        await expect(
          assertAudienceNotRevoked({ sub: item.did, aud: peer.longForm }, options),
        ).rejects.toThrow('audience is revoked')
      }
      await expect(
        assertAudienceNotRevoked({ sub: item.did, aud: peer.shortForm }, options),
      ).rejects.toThrow('audience is revoked')
      expect(resolutions).toBe(context === 'cold' && item.target.startsWith('#') ? 1 : 0)
      const controlCache = createInMemoryDIDCache()
      const control = {
        ...options,
        cache: controlCache,
        methods: [{ ...subject, resolveDenySet: async () => new Set([keyTarget('unrelated')]) }],
      }
      if (context === 'populated')
        await controlCache.set({ shortForm: peer.shortForm, doc: documents.doc })
      if (context === 'long-then-short')
        await assertAudienceNotRevoked({ sub: item.did, aud: peer.longForm }, control)
      await expect(
        assertAudienceNotRevoked({ sub: item.did, aud: peer.shortForm }, control),
      ).resolves.toBeUndefined()
    })
  }
}
for (const refusal of cases.refusals) {
  test(`short audience refuses ${refusal}`, async () => {
    const invalid: DIDDoc = { ...documents.doc, assertionMethod: [] }
    const aud = refusal.endsWith('invalid') ? encodePeer4(invalid).shortForm : peer.shortForm
    const doc = refusal.endsWith('invalid') ? invalid : { ...documents.doc, extra: true }
    const cache: DIDCache | undefined = refusal.startsWith('cache-')
      ? {
          get: () => (refusal === 'cache-missing' ? undefined : doc),
          set: () => {
            throw new Error('Unexpected cache write')
          },
        }
      : undefined
    const error = ['missing', 'no-context', 'cache-missing'].includes(refusal)
      ? 'document missing'
      : refusal.endsWith('invalid')
        ? 'assertionMethod'
        : refusal === 'resolver-error'
          ? 'resolver failed'
          : 'hash mismatch'
    await expect(
      assertAudienceNotRevoked(
        { sub: 'did:kokuin:subject', aud },
        {
          methods: [
            {
              method: 'kokuin',
              resolve: async () => {
                throw new Error('Unexpected signing lookup')
              },
              resolveDenySet: async () => new Set([keyTarget('unrelated')]),
            },
          ],
          cache,
          resolver: ['no-context', 'cache-missing'].includes(refusal)
            ? undefined
            : async () => {
                if (refusal === 'resolver-error') throw new Error('resolver failed')
                return refusal === 'missing' ? undefined : doc
              },
        },
      ),
    ).rejects.toThrow(error)
  })
}
test('DID-only deny sets need no short audience document', async () => {
  const options = {
    methods: [
      {
        method: 'kokuin',
        resolve: async () => {
          throw new Error('Unexpected signing lookup')
        },
        resolveDenySet: async () => new Set(['did:kokuin:other']),
      },
    ],
    resolver: async () => {
      throw new Error('Unexpected document lookup')
    },
  }
  await expect(
    assertAudienceNotRevoked({ sub: 'did:kokuin:subject', aud: peer.shortForm }, options),
  ).resolves.toBeUndefined()
  const subject = options.methods[0]
  if (!subject) throw new Error('Missing subject')
  subject.resolveDenySet = async () => new Set([peer.shortForm])
  await expect(
    assertAudienceNotRevoked({ sub: 'did:kokuin:subject', aud: peer.shortForm }, options),
  ).rejects.toThrow('audience is revoked')
})
