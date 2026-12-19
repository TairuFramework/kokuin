import { afterEach, expect, test, vi } from 'vitest'

import { resolveKidOrAuth } from '../src/did.js'
import * as multibase from '../src/multibase.js'
import { encodePeer4, validateDeviceDocument } from '../src/peer4.js'
import { deviceDocument } from './device-fixture.js'

afterEach(() => {
  vi.restoreAllMocks()
})

test('equal documents share encoding and key decoding across resolutions', () => {
  const encode = vi.spyOn(multibase, 'encodeMultibase')
  const hash = vi.spyOn(multibase, 'multihashSHA256')
  const decode = vi.spyOn(multibase, 'decodeMultibase')
  const doc = deviceDocument()
  const first = encodePeer4(doc)
  const key = resolveKidOrAuth(doc, { payloadType: 'mutation' })
  const copy = structuredClone(doc)
  const second = encodePeer4(copy)
  expect(second.doc).toBe(copy)
  expect(second.longForm).toBe(first.longForm)
  expect(resolveKidOrAuth(copy, { payloadType: 'mutation' })).toEqual(key)
  expect(encode).toHaveBeenCalledTimes(2)
  expect(hash).toHaveBeenCalledTimes(1)
  expect(decode).toHaveBeenCalledTimes(3)
})

test('returned keys are isolated and changed content is rechecked', () => {
  const doc = deviceDocument()
  const original = encodePeer4(doc)
  const keys = validateDeviceDocument(doc)
  const snapshot = structuredClone(keys)
  for (const key of Object.values(keys)) key.publicKey.fill(0)
  expect(validateDeviceDocument(doc)).toEqual(snapshot)
  doc.authentication = ['#missing']
  expect(encodePeer4(doc).longForm).not.toBe(original.longForm)
  expect(() => validateDeviceDocument(doc)).toThrow('missing-method')
})

test('a matching serialization cannot hide invalid fields or invoke extra getters', () => {
  const doc = deviceDocument()
  validateDeviceDocument(doc)
  encodePeer4(doc)
  const invalid = { ...doc, authentication: ['#missing'], toJSON: () => doc }
  expect(() => validateDeviceDocument(invalid)).toThrow('missing-method')
  const extra = Object.defineProperty(deviceDocument(), 'extra', {
    enumerable: true,
    get() {
      throw new Error('unused')
    },
  })
  expect(validateDeviceDocument(extra)).toEqual(validateDeviceDocument(doc))
  const hidden = Object.defineProperty(deviceDocument(), 'capabilityInvocation', {
    get: () => ['#key-0'],
  })
  expect(() => validateDeviceDocument(hidden)).toThrow('duplicate-relationship')
})

test('a changed write key resolves to the new bytes', () => {
  const doc = deviceDocument()
  const { write } = validateDeviceDocument(doc)
  const method = doc.verificationMethod.find(({ id }) => id === doc.authentication?.[0])
  if (method == null) throw new Error('Missing write key')
  const bytes = multibase.decodeMultibase(method.publicKeyMultibase)
  bytes[bytes.length - 1] = (bytes.at(-1) ?? 0) ^ 1
  method.publicKeyMultibase = multibase.encodeMultibase(bytes)
  const next = validateDeviceDocument(doc)
  expect(next.write.publicKey).not.toEqual(write.publicKey)
  expect(next.write.publicKey).toEqual(bytes.slice(-32))
})

test('schema checks run before using a matching encoding', () => {
  const doc = deviceDocument()
  encodePeer4(doc)
  validateDeviceDocument(doc)
  const invalid = { ...doc, authentication: [undefined], toJSON: () => doc }
  const input = Object.assign(deviceDocument(), invalid)
  expect(() => encodePeer4(input)).toThrow('did:peer:4 doc failed schema validation')
  expect(() => validateDeviceDocument(input)).toThrow('schema')
})
