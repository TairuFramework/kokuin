import { createTokenEncrypterAsync, decryptToken, encryptToken } from '@kokuin/jwe'
import type { KeyAgreementIdentityAgreeKeyParams } from '@kokuin/token'
import { x25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { agreementPath, deriveKeyPair } from '../src/derivation.js'
import { createInception, createRotate, didFromInception } from '../src/events.js'
import { createControllerResolver } from '../src/resolver.js'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

describe('encrypting to a did:kokuin: profile', () => {
  test('round-trips through a real folded log', async () => {
    const seed = new Uint8Array(32).fill(3)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [inception], events: [] }),
    })

    const encrypter = await createTokenEncrypterAsync({
      recipient: did,
      methods: [resolver],
    })
    const jwe = await encryptToken({ encrypter, plaintext: encoder.encode('hello') })

    const agreement = deriveKeyPair({
      seed,
      path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'X25519',
    })
    const recipient = {
      id: did,
      agreeKey: async ({ ephemeralPublicKey }: KeyAgreementIdentityAgreeKeyParams) => {
        return x25519.getSharedSecret(agreement.privateKey, ephemeralPublicKey)
      },
    }

    expect(decoder.decode(await decryptToken({ decrypter: recipient, jwe }))).toBe('hello')
  })

  test('a rotation moves the encryption target', async () => {
    const seed = new Uint8Array(32).fill(3)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [inception, rotate], events: [] }),
    })

    const encrypter = await createTokenEncrypterAsync({
      recipient: did,
      methods: [resolver],
    })
    const jwe = await encryptToken({
      encrypter,
      plaintext: encoder.encode('hello, rotated'),
    })

    const rotatedAgreement = deriveKeyPair({
      seed,
      path: agreementPath({ profile: 0, gen: 0, seq: 1 }),
      alg: 'X25519',
    })
    const rotatedRecipient = {
      id: did,
      agreeKey: async ({ ephemeralPublicKey }: KeyAgreementIdentityAgreeKeyParams) => {
        return x25519.getSharedSecret(rotatedAgreement.privateKey, ephemeralPublicKey)
      },
    }
    expect(decoder.decode(await decryptToken({ decrypter: rotatedRecipient, jwe }))).toBe(
      'hello, rotated',
    )

    const inceptionAgreement = deriveKeyPair({
      seed,
      path: agreementPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'X25519',
    })
    const inceptionRecipient = {
      id: did,
      agreeKey: async ({ ephemeralPublicKey }: KeyAgreementIdentityAgreeKeyParams) => {
        return x25519.getSharedSecret(inceptionAgreement.privateKey, ephemeralPublicKey)
      },
    }
    await expect(decryptToken({ decrypter: inceptionRecipient, jwe })).rejects.toThrow(
      /invalid (ghash )?tag/,
    )
  })
})
