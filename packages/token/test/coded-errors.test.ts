import { isPublicError } from '@sozai/error'
import { expect, expectTypeOf, test } from 'vitest'

import type { UnresolvableIssuerErrorParams } from '../src/index.js'
import {
  DIDDocumentMissingError,
  isDIDDocumentMissingError,
  isUnresolvableIssuerError,
  TokenErrors,
  UnresolvableIssuerError,
} from '../src/index.js'

test('the issuer constructor excludes the missing document reason', () => {
  expectTypeOf<{
    message: string
    reason: 'DID_DOCUMENT_MISSING'
    shortForm: string
  }>().not.toExtend<UnresolvableIssuerErrorParams>()
})

test('missing documents retain their short form and issuer error brands', () => {
  const shortForm = 'did:peer:4z1'
  const cause = new Error('offline')
  const error = new DIDDocumentMissingError(shortForm, { cause })
  expect(error).toBeInstanceOf(UnresolvableIssuerError)
  expect(isDIDDocumentMissingError(error)).toBe(true)
  expect(isUnresolvableIssuerError(error)).toBe(true)
  expect(error.cause).toBe(cause)
  expect(error.shortForm).toBe(shortForm)
  expect(error.data).toStrictEqual({ reason: 'DID_DOCUMENT_MISSING', shortForm })
  expect(TokenErrors.is(error, 'DID_DOCUMENT_MISSING')).toBe(true)
  expect(isPublicError(error)).toBe(false)
})

test.each([null, undefined, false, 0, new Error('offline')])(
  'issuer resolution depends on a non-null cause %s',
  (cause) => {
    const message = 'Unknown DID'
    for (const error of [
      new UnresolvableIssuerError(message, { cause }),
      new UnresolvableIssuerError({ message, options: { cause } }),
    ]) {
      expect(error.cause).toBe(cause)
      expect(error.message).toBe(message)
      expect(error.reason).toBe(cause == null ? 'ISSUER_UNRESOLVABLE' : 'ISSUER_RESOLUTION_FAILED')
    }
  },
)

test('the missing signature reason preserves the signed header diagnostic', () => {
  const message = 'Missing signature for token with signed header'
  const error = TokenErrors.create('MISSING_SIGNATURE', { message })
  expect(error).toMatchObject({ message, reason: 'MISSING_SIGNATURE', code: 'KK02' })
})
