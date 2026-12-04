import { sha256 } from '@noble/hashes/sha2.js'

import { didFor } from './events.js'

export type ProfileEntry = {
  index: number
  did: string
  handle: string
}

const encoder = new TextEncoder()

const CONSONANTS = 'bdfghjkmnprstvwz'
const VOWELS = 'aeou'

export function handleForDID(did: string): string {
  const digest = sha256(encoder.encode(did))
  const pick = (alphabet: string, byte: number | undefined): string => {
    if (byte === undefined) {
      throw new Error('handleForDID: digest too short')
    }
    return alphabet[byte % alphabet.length] ?? ''
  }
  const syllables: Array<string> = []
  for (let i = 0; i < 3; i++) {
    syllables.push(
      pick(CONSONANTS, digest[i * 3]) +
        pick(VOWELS, digest[i * 3 + 1]) +
        pick(CONSONANTS, digest[i * 3 + 2]),
    )
  }
  return syllables.join('-')
}

export type EnumerateProfilesParams = { seed: Uint8Array; count: number }

export function enumerateProfiles({ count, seed }: EnumerateProfilesParams): Array<ProfileEntry> {
  if (!Number.isInteger(count) || count < 1) {
    throw new Error('enumerateProfiles: count must be at least 1')
  }
  const entries: Array<ProfileEntry> = []
  for (let index = 0; index < count; index++) {
    const did = didFor({ seed, profile: index })
    entries.push({ index, did, handle: handleForDID(did) })
  }
  return entries
}
