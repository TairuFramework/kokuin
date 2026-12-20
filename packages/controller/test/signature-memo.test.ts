import { createSignatureAlgorithms, nobleCrypto, signatureAlgorithms } from '@kokuin/crypto'
import { expect, test, vi } from 'vitest'

import { createInception, didFromInception, verifySignatures } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { ControllerFoldScope } from '../src/fold-scope.js'

const signed = await createInception({ seed: new Uint8Array(32).fill(71), profile: 0 })
const params = { ...signed, keys: signed.event.k }

test('folds share successes across scopes only within the same provider', async () => {
  const crypto = { ...nobleCrypto, verifyBatch: vi.fn(nobleCrypto.verifyBatch) }
  const fold = {
    did: didFromInception(signed.event),
    input: { chain: [signed], events: [] },
    crypto,
  }
  for (const foldScope of [undefined, undefined, new ControllerFoldScope()]) {
    expect((await foldLog({ ...fold, foldScope })).ok).toBe(true)
  }
  expect(crypto.verifyBatch).toHaveBeenCalledTimes(1)
  expect(
    (await foldLog({ ...fold, crypto: { ...crypto, verifyBatch: async () => [false] } })).ok,
  ).toBe(false)
})

test('mutated signatures, messages, keys and algorithms each require verification', async () => {
  const other = await createInception({ seed: new Uint8Array(32).fill(72), profile: 0 })
  const crypto = { ...nobleCrypto, verifyBatch: vi.fn(nobleCrypto.verifyBatch) }
  const input = { ...structuredClone(params), crypto }
  expect(await verifySignatures(input)).toBe(true)
  input.sigs.splice(0, 1, ...other.sigs)
  expect(await verifySignatures(input)).toBe(false)
  input.sigs = signed.sigs
  input.event.s++
  expect(await verifySignatures(input)).toBe(false)
  expect(await verifySignatures({ ...params, crypto, keys: other.event.k })).toBe(false)
  const descriptor = signatureAlgorithms.get('ML-DSA-65-Ed25519')
  if (!descriptor) throw new Error('Missing composite algorithm')
  const algorithms = createSignatureAlgorithms([{ ...descriptor, name: 'X-OTHER' }])
  crypto.verifyBatch.mockResolvedValueOnce([false])
  expect(await verifySignatures({ ...params, crypto, algorithms, signing: ['X-OTHER'] })).toBe(
    false,
  )
  expect(crypto.verifyBatch).toHaveBeenCalledTimes(5)
})

test('only successful complete batches are remembered', async () => {
  const verifyBatch = vi.fn(nobleCrypto.verifyBatch).mockRejectedValueOnce(new Error('offline'))
  const input = { ...params, crypto: { ...nobleCrypto, verifyBatch } }
  await expect(verifySignatures(input)).rejects.toThrow('offline')
  for (const result of [[false], [], [true, true], new Array<boolean>(1)]) {
    verifyBatch.mockResolvedValueOnce(result)
    expect(await verifySignatures(input)).toBe(false)
  }
  expect(await verifySignatures(input)).toBe(true)
  expect(await verifySignatures(input)).toBe(true)
  expect(verifyBatch).toHaveBeenCalledTimes(6)
})
