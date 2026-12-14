import { canonicalStringify } from '@sozai/json'
import { expect, test } from 'vitest'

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
