import { mnemonicToSeed as deriveSeed, entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { Result } from '@sozai/result'
import type { Runtime } from '@sozai/runtime'

const englishWords = new Set(wordlist)

export type GenerateMnemonicParams = { runtime: Pick<Runtime, 'getRandomValues'> }

export function generateMnemonic({ runtime }: GenerateMnemonicParams): string {
  const entropy = new Uint8Array(16)
  try {
    runtime.getRandomValues(entropy)
    return entropyToMnemonic(entropy, wordlist)
  } finally {
    entropy.fill(0)
  }
}

export type MnemonicFailure =
  | { reason: 'word-count' }
  | { reason: 'unknown-words'; positions: Array<number> }
  | { reason: 'checksum' }

export function readMnemonic(text: string): Result<string, MnemonicFailure> {
  if (text.length > 1000) return Result.error({ reason: 'word-count' })
  const words = text
    .normalize('NFKD')
    .replace(/[\u200b\ufeff]/g, ' ')
    .replace(/\p{Cf}/gu, '')
    .toLowerCase()
    .trim()
    .split(/\s+/)
  if (words.length !== 12 && words.length !== 24) return Result.error({ reason: 'word-count' })
  const positions: Array<number> = []
  for (const [index, word] of words.entries()) {
    if (!englishWords.has(word)) positions.push(index + 1)
  }
  if (positions.length > 0) return Result.error({ reason: 'unknown-words', positions })
  const mnemonic = words.join(' ')
  try {
    mnemonicToEntropy(mnemonic, wordlist).fill(0)
  } catch {
    return Result.error({ reason: 'checksum' })
  }
  return Result.ok(mnemonic)
}

export async function mnemonicToSeed(mnemonic: string): Promise<Uint8Array> {
  const seed = await deriveSeed(mnemonic)
  if (seed.constructor === Uint8Array) return seed
  try {
    return new Uint8Array(seed)
  } finally {
    seed.fill(0)
  }
}
