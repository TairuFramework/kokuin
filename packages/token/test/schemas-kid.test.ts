import { createSignatureAlgorithms, SIGNATURE_ALGORITHM_DESCRIPTORS } from '@kokuin/crypto'
import { TEST_BLAKE3_DESCRIPTOR } from '@kokuin/test-utils'
import { isType } from '@sozai/schema'
import { describe, expect, it } from 'vitest'

import { createSignedHeaderValidator, validateSignedHeader } from '../src/schemas.js'

describe('signedHeaderSchema kid', () => {
  it('accepts a header with kid', () => {
    expect(isType(validateSignedHeader, { typ: 'JWT', alg: 'EdDSA', kid: '#key-0' })).toBe(true)
  })

  it('accepts a header without kid', () => {
    expect(isType(validateSignedHeader, { typ: 'JWT', alg: 'EdDSA' })).toBe(true)
  })

  it('rejects a header with non-string kid', () => {
    expect(isType(validateSignedHeader, { typ: 'JWT', alg: 'EdDSA', kid: 42 })).toBe(false)
  })
})

it('shares header validation between shipped and injected registries', () => {
  const algorithms = createSignatureAlgorithms([
    ...SIGNATURE_ALGORITHM_DESCRIPTORS,
    TEST_BLAKE3_DESCRIPTOR,
  ])
  const custom = createSignedHeaderValidator({ algorithms })
  const shipped = createSignedHeaderValidator({})
  expect(shipped).toBe(validateSignedHeader)
  for (const validate of [shipped, custom]) {
    expect(isType(validate, { typ: 'JWT', alg: 'EdDSA', kid: '#key' })).toBe(true)
    expect(isType(validate, { typ: 'JWT', alg: 'EdDSA', kid: 42 })).toBe(false)
    expect(isType(validate, { typ: 'other', alg: 'EdDSA' })).toBe(false)
    expect(isType(validate, { typ: 'JWT', alg: 'unknown' })).toBe(false)
  }
  const header = { typ: 'JWT', alg: 'X-TEST-BLAKE3' }
  expect(isType(shipped, header)).toBe(false)
  expect(isType(custom, header)).toBe(true)
  expect(
    isType(createSignedHeaderValidator({ algorithms: createSignatureAlgorithms([]) }), header),
  ).toBe(false)
})
