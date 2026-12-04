import { readFileSync } from 'node:fs'
import { blake3 } from '@noble/hashes/blake3.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import { expect, test } from 'vitest'

import { CAPABILITY_DIGEST_PATTERN, capabilityDigest } from '../src/index.js'

type GoldenFixture = {
  cases: Array<{ name: string; input: { capabilities?: Array<string> } }>
}

const fixture: GoldenFixture = JSON.parse(
  readFileSync(new URL('./golden/capability.json', import.meta.url), 'utf8'),
)
const tokens = fixture.cases.find(
  (entry) => entry.name === 'chain: two links (checkDelegationChain)',
)?.input.capabilities
const token = tokens?.[0]
const otherToken = tokens?.[1]
if (token == null || otherToken == null) {
  throw new Error('Missing signed capability golden fixtures')
}

test('digestIsBlake3HexOfTokenBytes', () => {
  expect(capabilityDigest(token)).toBe(bytesToHex(blake3(utf8ToBytes(token))))
  expect(capabilityDigest('abc')).toBe(
    '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85',
  )
  expect(capabilityDigest('能力🔑')).toBe(bytesToHex(blake3(utf8ToBytes('能力🔑'))))
})

test('differentTokensDifferentDigests', () => {
  expect(capabilityDigest(token)).not.toBe(capabilityDigest(otherToken))
})

test('digestMatchesPattern', () => {
  expect(CAPABILITY_DIGEST_PATTERN).toEqual(/^[0-9a-f]{64}$/)
  expect(capabilityDigest(token)).toMatch(CAPABILITY_DIGEST_PATTERN)
  expect(CAPABILITY_DIGEST_PATTERN.test('a'.repeat(63))).toBe(false)
  expect(CAPABILITY_DIGEST_PATTERN.test('a'.repeat(65))).toBe(false)
  expect(CAPABILITY_DIGEST_PATTERN.test('A'.repeat(64))).toBe(false)
  expect(CAPABILITY_DIGEST_PATTERN.test('g'.repeat(64))).toBe(false)
})
