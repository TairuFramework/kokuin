import { afterEach, expect, test, vi } from 'vitest'

import { resolveKidOrAuth } from '../src/did.js'
import * as multibase from '../src/multibase.js'
import { encodePeer4, validateMultiKeyDocument } from '../src/peer4.js'
import { multiKeyDocument } from './multi-key-fixture.js'

afterEach(() => {
  vi.restoreAllMocks()
})

test('equal documents share encoding and key decoding across resolutions', () => {
  const encode = vi.spyOn(multibase, 'encodeMultibase')
  const hash = vi.spyOn(multibase, 'multihashSHA256')
  const decode = vi.spyOn(multibase, 'decodeMultibase')
  const doc = multiKeyDocument()
  const first = encodePeer4(doc)
  const key = resolveKidOrAuth(doc, { keyPurpose: 'write' })
  const copy = structuredClone(doc)
  const second = encodePeer4(copy)
  expect(second.doc).toBe(copy)
  expect(second.longForm).toBe(first.longForm)
  expect(resolveKidOrAuth(copy, { keyPurpose: 'write' })).toEqual(key)
  expect(encode).toHaveBeenCalledTimes(2)
  expect(hash).toHaveBeenCalledTimes(1)
  expect(decode).toHaveBeenCalledTimes(3)
})

test('returned keys are isolated and changed content is rechecked', () => {
  const doc = multiKeyDocument()
  const original = encodePeer4(doc)
  const keys = validateMultiKeyDocument(doc)
  const snapshot = structuredClone(keys)
  for (const key of Object.values(keys)) key.publicKey.fill(0)
  expect(validateMultiKeyDocument(doc)).toEqual(snapshot)
  doc.authentication = ['#missing']
  expect(encodePeer4(doc).longForm).not.toBe(original.longForm)
  expect(() => validateMultiKeyDocument(doc)).toThrow('missing-method')
})

test('a matching serialization cannot hide invalid fields or invoke extra getters', () => {
  const doc = multiKeyDocument()
  validateMultiKeyDocument(doc)
  encodePeer4(doc)
  const invalid = { ...doc, authentication: ['#missing'], toJSON: () => doc }
  expect(() => validateMultiKeyDocument(invalid)).toThrow('missing-method')
  const extra = Object.defineProperty(multiKeyDocument(), 'extra', {
    enumerable: true,
    get() {
      throw new Error('unused')
    },
  })
  expect(validateMultiKeyDocument(extra)).toEqual(validateMultiKeyDocument(doc))
  const hidden = Object.defineProperty(multiKeyDocument(), 'capabilityInvocation', {
    get: () => ['#key-0'],
  })
  expect(() => validateMultiKeyDocument(hidden)).toThrow('duplicate-relationship')
})

test('a changed write key resolves to the new bytes', () => {
  const doc = multiKeyDocument()
  const { write } = validateMultiKeyDocument(doc)
  const method = doc.verificationMethod.find(({ id }) => id === doc.authentication?.[0])
  if (method == null) throw new Error('Missing write key')
  const bytes = multibase.decodeMultibase(method.publicKeyMultibase)
  bytes[bytes.length - 1] = (bytes.at(-1) ?? 0) ^ 1
  method.publicKeyMultibase = multibase.encodeMultibase(bytes)
  const next = validateMultiKeyDocument(doc)
  expect(next.write.publicKey).not.toEqual(write.publicKey)
  expect(next.write.publicKey).toEqual(bytes.slice(-32))
})

test('schema checks run before using a matching encoding', () => {
  const doc = multiKeyDocument()
  encodePeer4(doc)
  validateMultiKeyDocument(doc)
  const invalid = { ...doc, authentication: [undefined], toJSON: () => doc }
  const input = Object.assign(multiKeyDocument(), invalid)
  expect(() => encodePeer4(input)).toThrow('did:peer:4 doc failed schema validation')
  expect(() => validateMultiKeyDocument(input)).toThrow('schema')
})
