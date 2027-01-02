import { Buffer } from 'node:buffer'
import { didFor } from '@kokuin/controller'
import * as bip39 from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { Result } from '@sozai/result'
import { createRuntime } from '@sozai/runtime'
import { afterEach, expect, test, vi } from 'vitest'

import { generateMnemonic, mnemonicToSeed, readMnemonic } from '../src/mnemonic.js'

vi.mock(import('@scure/bip39'), async (original) => ({ ...(await original()) }))

const SHORT = `${'abandon '.repeat(11)}about`
const LONG = `${'abandon '.repeat(23)}art`

afterEach(() => {
  vi.restoreAllMocks()
})

test.each([
  [
    SHORT,
    '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4',
  ],
  [
    LONG,
    '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
  ],
])('gives the seed of the standard', async (mnemonic, hex) => {
  const seed = await mnemonicToSeed(mnemonic)
  expect(Buffer.from(seed).toString('hex') === hex).toBe(true)
})

test.each([
  [SHORT, 'did:kokuin:zQmWQ7pHxBNM398dqzeQZS7DXsiCvL6bi4iUwznbmEoCnGK'],
  [LONG, 'did:kokuin:zQmeYkRpeAYi1mKcYFdp94x6me3CMEW28vSKoPpVADDdUyV'],
])('gives a fixed controller for each length', async (mnemonic, did) => {
  const seed = await mnemonicToSeed(mnemonic)
  expect(didFor({ seed, profile: 0 })).toBe(did)
})

test('copies and clears a Buffer seed', async () => {
  const buffer = Buffer.alloc(64, 7)
  vi.spyOn(bip39, 'mnemonicToSeed').mockResolvedValueOnce(buffer)
  const seed = await mnemonicToSeed(SHORT)
  expect(seed.constructor === Uint8Array).toBe(true)
  expect(seed.every((value) => value === 7)).toBe(true)
  expect(buffer.every((value) => value === 0)).toBe(true)
})

test('makes 12 words from the given random bytes', () => {
  const runtime = createRuntime({
    getRandomValues(array) {
      new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(0)
      return array
    },
  })
  expect(generateMnemonic({ runtime }) === SHORT).toBe(true)
  const random = createRuntime()
  const phrases = new Set<string>()
  for (let index = 0; index < 10; index++) {
    const phrase = generateMnemonic({ runtime: random })
    expect(readMnemonic(phrase).ok).toBe(true)
    phrases.add(phrase)
  }
  expect(phrases.size).toBe(10)
})

test.each([false, true])('overwrites the random bytes even on failure (%s)', (fail) => {
  let bytes: Uint8Array | undefined
  const runtime = createRuntime({
    getRandomValues(array) {
      bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength).fill(9)
      return array
    },
  })
  if (fail) {
    vi.spyOn(bip39, 'entropyToMnemonic').mockImplementationOnce(() => {
      throw new Error('conversion failed')
    })
    expect(() => generateMnemonic({ runtime })).toThrow('conversion failed')
  } else {
    generateMnemonic({ runtime })
  }
  expect(bytes?.length).toBe(16)
  expect(bytes?.every((value) => value === 0)).toBe(true)
})

test.each([SHORT, LONG])('reads capitals, tabs, line breaks and outer spaces', (phrase) => {
  const input = phrase
    .replace('abandon ', 'ABANDON\t')
    .replace(' ', '\r\n')
    .replace(/ (?=[a-z]+$)/, '  ')
    .replace(/a(?=[a-z]+$)/, 'A')
  expect(readMnemonic(`\n  ${input} `)).toEqual(Result.ok(phrase))
})

test.each([
  ['a zero-width space at the end', `${SHORT}\u200b`],
  ['a zero-width space as the separator', SHORT.replaceAll(' ', '\u200b')],
  ['a byte order mark as the separator', SHORT.replaceAll(' ', '\ufeff')],
  ['a left-to-right mark at the start', `\u200e${SHORT}`],
  ['a soft hyphen in a word', SHORT.replace('about', 'ab\u00adout')],
])('reads %s', (_name, input) => {
  expect(readMnemonic(input)).toEqual(Result.ok(SHORT))
})

test('overwrites the entropy that it decodes', () => {
  const decode = vi.spyOn(bip39, 'mnemonicToEntropy')
  expect(
    readMnemonic('legal winner thank year wave sausage worth useful legal winner thank yellow').ok,
  ).toBe(true)
  const decoded: Uint8Array = decode.mock.results[0]?.value
  expect(decoded).toHaveLength(16)
  expect(decoded.every((value) => value === 0)).toBe(true)
})

test('checks the limit before NFKD normalisation', () => {
  const input = SHORT.replace('a', 'ａ').padEnd(1000)
  expect(readMnemonic(input)).toEqual(Result.ok(SHORT))
  const normalize = vi.spyOn(String.prototype, 'normalize')
  const over = readMnemonic(`${input} `)
  const huge = readMnemonic('a'.repeat(1_000_000))
  expect(normalize.mock.calls.length).toBe(0)
  expect(over).toEqual(Result.error({ reason: 'word-count' }))
  expect(huge).toEqual(over)
})

test.each([0, 11, 13, 15, 18, 21, 23, 25])('refuses other lengths (%i)', (count) => {
  const phrase =
    count === 15 ? bip39.entropyToMnemonic(new Uint8Array(20), wordlist) : 'abandon '.repeat(count)
  expect(readMnemonic(count < 18 ? SHORT : LONG).ok).toBe(true)
  expect(readMnemonic(phrase)).toEqual(Result.error({ reason: 'word-count' }))
})

test('names the unknown words by position', () => {
  const words = SHORT.split(' ')
  expect(readMnemonic(SHORT).ok).toBe(true)
  words[2] = 'zzzz'
  words[6] = 'zzzz'
  expect(readMnemonic(words.join(' '))).toEqual(
    Result.error({ reason: 'unknown-words', positions: [3, 7] }),
  )
  expect(readMnemonic(words.slice(1).join(' '))).toEqual(Result.error({ reason: 'word-count' }))
})

test('refuses a wrong checksum', () => {
  expect(readMnemonic(SHORT).ok).toBe(true)
  expect(readMnemonic('abandon '.repeat(12))).toEqual(Result.error({ reason: 'checksum' }))
})

test.each(['abandon '.repeat(11), SHORT.replace('about', 'zzzz'), 'abandon '.repeat(12)])(
  'never repeats the words',
  (input) => {
    const result = readMnemonic(input)
    expect(result.ok).toBe(false)
    const serialized = JSON.stringify(result)
    expect(
      input
        .trim()
        .split(' ')
        .some((word) => serialized.includes(word)),
    ).toBe(false)
  },
)
