import { expect, test } from 'vitest'

import * as crypto from '../src/index.js'

test.each([
  ['ES256', true, false, false],
  ['EdDSA', true, false, false],
  ['ML-DSA-65-Ed25519', false, false, true],
  ['X-Wing', false, false, false],
  ['toString', false, false, false],
  ['unknown', false, false, false],
] as const)('signature security of %s', (alg, classical, pq, hybrid) => {
  expect([
    crypto.isClassicalSigningAlg(alg),
    crypto.isPostQuantumSigningAlg(alg),
    crypto.isHybridSigningAlg(alg),
  ]).toEqual([classical, pq, hybrid])
})
test.each(['X-Wing', 'ES256', 'EdDSA', 'ML-DSA-65-Ed25519', 'toString', 'unknown'])(
  'agreement security of %s',
  (alg) => {
    expect([
      crypto.isClassicalAgreementAlg(alg),
      crypto.isPostQuantumAgreementAlg(alg),
      crypto.isHybridAgreementAlg(alg),
    ]).toEqual([false, false, alg === 'X-Wing'])
  },
)
test('custom security applies only to new names', () => {
  const signing = crypto.createSignatureAlgorithms(
    crypto.SIGNATURE_ALGORITHM_DESCRIPTORS.map((d) => ({ ...d, security: 'post-quantum' })),
  )
  const agreement = crypto.createAgreementAlgorithms(
    crypto.AGREEMENT_ALGORITHM_DESCRIPTORS.map((d) => ({ ...d, security: 'classical' })),
  )
  expect(crypto.isClassicalSigningAlg('ES256', signing)).toBe(true)
  expect(crypto.isHybridSigningAlg('ML-DSA-65-Ed25519', signing)).toBe(true)
  expect(crypto.isClassicalSigningAlg('EdDSA', signing)).toBe(true)
  expect(crypto.isHybridAgreementAlg('X-Wing', agreement)).toBe(true)
  const pq = crypto.createSignatureAlgorithms(
    crypto.SIGNATURE_ALGORITHM_DESCRIPTORS.map((d) => ({
      ...d,
      name: `custom${d.name}`,
      security: 'post-quantum',
    })),
  )
  const kem = crypto.createAgreementAlgorithms(
    crypto.AGREEMENT_ALGORITHM_DESCRIPTORS.map((d) => ({
      ...d,
      name: 'custom',
      security: 'post-quantum',
    })),
  )
  expect(crypto.isPostQuantumSigningAlg('customES256', pq)).toBe(true)
  expect(crypto.isPostQuantumAgreementAlg('custom', kem)).toBe(true)
})
