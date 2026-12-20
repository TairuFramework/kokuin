import { readFile, writeFile } from 'node:fs/promises'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'

import { deriveCompositeKeyPair } from '../src/composite.ts'

const path = new URL('../test/fixtures/composite-derive.json', import.meta.url)
const corpus: { vectors: Array<{ name: string; seed: string }> } = JSON.parse(
  await readFile(path, 'utf8'),
)
const vectors = corpus.vectors.map(({ name, seed }) => {
  const keys = deriveCompositeKeyPair({ seed: hexToBytes(seed) })
  return {
    name,
    seed,
    privateKey: bytesToHex(keys.privateKey),
    publicKey: bytesToHex(keys.publicKey),
  }
})
await writeFile(path, `${JSON.stringify({ vectors }, null, 2)}\n`)
