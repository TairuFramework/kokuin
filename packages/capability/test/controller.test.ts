import {
  createControllerResolver,
  createInception,
  didFromInception,
  keyTarget,
} from '@kokuin/controller'
import { createSigningIdentityForDID, verifyToken } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { concatBytes } from '@sozai/bytes'
import { expect, test, vi } from 'vitest'

import { audienceConfirmation } from '../src/controller.js'

vi.mock('@sozai/bytes', { spy: true })

test('refuses prototype names before concatenating an audience key', () => {
  vi.mocked(concatBytes).mockClear()
  expect(() => {
    audienceConfirmation({ alg: 'constructor', publicKey: new Uint8Array(32) })
  }).toThrow(
    expect.objectContaining({
      message: 'Unsupported signature algorithm',
      code: 'KK02',
      reason: 'UNSUPPORTED_ALGORITHM',
    }),
  )
  expect(concatBytes).not.toHaveBeenCalled()
})

test('refuses an Ed25519 capability claiming a controller issuer', async () => {
  const inception = await createInception({ seed: new Uint8Array(32).fill(27), profile: 0 })
  const did = didFromInception(inception.event)
  const privateKey = new Uint8Array(32).fill(28)
  const signer = createSigningIdentityForDID({
    id: did,
    alg: 'EdDSA',
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
  })
  const token = await signer.signToken({
    header: { kid: keyTarget(inception.event.k[0] as string) },
    payload: { act: 'write', res: 'doc/1', aud: did, sub: did },
  })
  const resolver = createControllerResolver({
    loadLog: async () => ({ chain: [inception], events: [] }),
  })
  await expect(
    verifyToken({ keyPurpose: 'authority', token, methods: [resolver] }),
  ).rejects.toThrow(/header algorithm does not match/)
})
