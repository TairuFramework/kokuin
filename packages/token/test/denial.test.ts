import { LRUCache } from '@sozai/cache'
import { canonicalStringify } from '@sozai/json'
import { expect, test, vi } from 'vitest'

import { documentDenied } from '../src/denial.js'
import { encodeMultibase, multihashSHA256 } from '../src/multibase.js'
import { encodePeer4 } from '../src/peer4.js'
import cases from './fixtures/document-denials.json' with { type: 'json' }

const peer = encodePeer4(cases.doc)
function target(key: string): string {
  return `#${encodeMultibase(multihashSHA256(new TextEncoder().encode(canonicalStringify(key))))}`
}
for (const item of cases.cases) {
  test(`${item.name} denial covers the document`, () => {
    const ref = item.relationship === null ? null : Reflect.get(cases.doc, item.relationship)?.[0]
    const method = cases.doc.verificationMethod.find((method) => method.id === ref)
    const denial = method ? target(method.publicKeyMultibase) : peer.shortForm
    expect(documentDenied({ deny: new Set([denial]), did: peer.longForm })).toBe(true)
    expect(documentDenied({ deny: new Set([target('unrelated')]), did: peer.longForm })).toBe(false)
  })
}
test('DID aliases and the single did:key method match', () => {
  expect(documentDenied({ deny: new Set([peer.longForm]), did: peer.shortForm })).toBe(true)
  const key = cases.doc.verificationMethod[0]?.publicKeyMultibase
  if (!key) throw new Error('Missing key')
  const did = `did:key:${key}`
  expect(documentDenied({ deny: new Set([target(key)]), did })).toBe(true)
  expect(documentDenied({ deny: new Set([did]), did })).toBe(true)
  expect(documentDenied({ deny: new Set([key]), did })).toBe(false)
})
test('unresolved short forms fail closed for key targets; DID-only sets need no document', () => {
  for (const method of cases.doc.verificationMethod) {
    expect(
      documentDenied({ deny: new Set([target(method.publicKeyMultibase)]), did: peer.shortForm }),
    ).toBe(true)
  }
  expect(documentDenied({ deny: new Set(['did:kokuin:other']), did: peer.shortForm })).toBe(false)
  expect(documentDenied({ deny: new Set(), did: 'did:kokuin:unresolved' })).toBe(false)
  expect(documentDenied({ deny: new Set(), did: 'did:peer:4zBroken:zBroken' })).toBe(true)
  expect(documentDenied({ deny: new Set(), did: 'did:key:zBroken' })).toBe(true)
})

test('invalid and unrelated identifiers never occupy the target cache', () => {
  const get = vi.spyOn(LRUCache.prototype, 'get')
  const set = vi.spyOn(LRUCache.prototype, 'set')
  try {
    for (const [did, denied, oversized] of [
      ['did:peer:4zBad:zBad', true, false],
      ['did:key:zBad', true, false],
      ['did:kokuin:other', false, false],
      [`did:peer:4zHash:z${'1'.repeat(10000)}`, true, true],
      [`did:peer:4z${'1'.repeat(64)}:zBad`, true, true],
      [`did:key:z${'1'.repeat(200)}`, true, true],
    ] as const) {
      expect(documentDenied({ did, deny: new Set() })).toBe(denied)
      expect.soft(set.mock.calls.some(([key]) => key === did)).toBe(false)
      if (oversized) expect.soft(get.mock.calls.some(([key]) => key === did)).toBe(false)
    }
  } finally {
    get.mockRestore()
    set.mockRestore()
  }
})
