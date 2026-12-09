import {
  createFullIdentity,
  createIdentity,
  createKeyAgreementIdentity,
  getAgreementKey,
  type KEMIdentity,
  randomIdentity,
  randomPrivateKey,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { fromB64U, toB64U } from '@sozai/codec'
import { b64uFromJSON, b64uToJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import { concatKDF, createTokenEncrypter, decryptToken, encryptToken } from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

describe('concatKDF', () => {
  test('derives 256-bit key from shared secret', () => {
    const sharedSecret = new Uint8Array(32).fill(0xab)
    const key = concatKDF({
      sharedSecret,
      keyLength: 256,
      algorithmID: 'A256GCM',
      partyUInfo: new Uint8Array(0),
      partyVInfo: new Uint8Array(0),
    })
    expect(key).toBeInstanceOf(Uint8Array)
    expect(key.length).toBe(32)
  })

  test('different algorithmID produces different key', () => {
    const sharedSecret = new Uint8Array(32).fill(0xab)
    const key1 = concatKDF({
      sharedSecret,
      keyLength: 256,
      algorithmID: 'A256GCM',
      partyUInfo: new Uint8Array(0),
      partyVInfo: new Uint8Array(0),
    })
    const key2 = concatKDF({
      sharedSecret,
      keyLength: 256,
      algorithmID: 'A256KW',
      partyUInfo: new Uint8Array(0),
      partyVInfo: new Uint8Array(0),
    })
    expect(Buffer.from(key1).equals(Buffer.from(key2))).toBe(false)
  })

  test('different partyInfo produces different key', () => {
    const sharedSecret = new Uint8Array(32).fill(0xab)
    const params = {
      sharedSecret,
      keyLength: 256,
      algorithmID: 'A256GCM',
    }
    const key1 = concatKDF({
      ...params,
      partyUInfo: new Uint8Array([1]),
      partyVInfo: new Uint8Array(0),
    })
    const key2 = concatKDF({
      ...params,
      partyUInfo: new Uint8Array([2]),
      partyVInfo: new Uint8Array(0),
    })
    expect(Buffer.from(key1).equals(Buffer.from(key2))).toBe(false)
  })
})

function edToX25519Public(edPrivateKey: Uint8Array): Uint8Array {
  const edPublicKey = ed25519.getPublicKey(edPrivateKey)
  return ed25519.utils.toMontgomery(edPublicKey)
}

describe('JWE encrypt and decrypt', () => {
  test('round-trip encrypt/decrypt with X25519 ECDH-ES', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const x25519Public = edToX25519Public(privateKey)

    const encrypter = createTokenEncrypter({ recipient: x25519Public, algorithm: 'X25519' })
    const decrypter = createKeyAgreementIdentity(privateKey)

    const plaintext = new TextEncoder().encode('hello world')
    const jwe = await encryptToken({ encrypter, plaintext })
    const decrypted = await decryptToken({ decrypter, jwe })

    expect(new TextDecoder().decode(decrypted)).toBe('hello world')
  })

  test('JWE compact serialization has 5 parts', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const x25519Public = edToX25519Public(privateKey)

    const encrypter = createTokenEncrypter({ recipient: x25519Public, algorithm: 'X25519' })
    const plaintext = new TextEncoder().encode('test')
    const jwe = await encryptToken({ encrypter, plaintext })

    const parts = jwe.split('.')
    expect(parts.length).toBe(5)
    expect(parts[1]).toBe('')
  })

  test('decrypt fails with wrong key', async () => {
    const privateKey1 = ed25519.utils.randomSecretKey()
    const x25519Public1 = edToX25519Public(privateKey1)

    const privateKey2 = ed25519.utils.randomSecretKey()

    const encrypter = createTokenEncrypter({ recipient: x25519Public1, algorithm: 'X25519' })
    const decrypter = createKeyAgreementIdentity(privateKey2)

    const plaintext = new TextEncoder().encode('secret')
    const jwe = await encryptToken({ encrypter, plaintext })

    await expect(decryptToken({ decrypter, jwe })).rejects.toThrow(/^aes-gcm: invalid tag$/)
  })
})

describe('HPKE JWE', () => {
  test('round-trips a token to a long-form did:peer:4', async () => {
    const identity = await createKEMRecipient()
    const encrypter = createTokenEncrypter({ recipient: identity.longForm })
    const plaintext = new TextEncoder().encode('from DID')
    const first = await encryptToken({ encrypter, plaintext })
    const second = await encryptToken({ encrypter, plaintext })
    expect(first).not.toBe(second)
    for (const jwe of [first, second])
      expect(await decryptToken({ decrypter: identity, jwe })).toEqual(plaintext)
  })

  test('header has alg HPKE-XWING-SHA512-A256GCM-KE, enc A256GCM, ek of 1120 bytes, kid equal to the recipient key', async () => {
    const identity = await createKEMRecipient()
    const jwe = await createTokenEncrypter({ recipient: identity.longForm }).encrypt(
      new Uint8Array(),
    )
    const parts = jwe.split('.')
    const header = b64uToJSON<Record<string, string>>(parts[0] ?? '')
    expect(Object.keys(header).sort()).toEqual(['alg', 'ek', 'enc', 'kid'])
    expect(header.alg).toBe('HPKE-XWING-SHA512-A256GCM-KE')
    expect(header.enc).toBe('A256GCM')
    expect(fromB64U(header.ek ?? '')).toHaveLength(1120)
    expect(header.kid).toBe(getAgreementKey(identity.doc)?.encoded)
    expect(fromB64U(parts[1] ?? '')).toHaveLength(48)
    expect(fromB64U(parts[2] ?? '')).toHaveLength(12)
    expect(fromB64U(parts[4] ?? '')).toHaveLength(16)
  })

  test('rejects a did:key recipient', () => {
    const recipient = randomIdentity().id
    expect(() => createTokenEncrypter({ recipient })).toThrow(recipient)
  })

  test('rejects a short-form did:peer recipient', async () => {
    const identity = await createKEMRecipient()
    expect(() => createTokenEncrypter({ recipient: identity.id })).toThrow(identity.id)
  })

  test('rejects a non-X-Wing recipient', async () => {
    const identity = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X25519' },
      ],
    })
    expect(() => createTokenEncrypter({ recipient: identity.longForm })).toThrow(identity.longForm)
  })

  test('rejects a token whose kid the decrypter does not hold', async () => {
    const identity = await createKEMRecipient()
    const other = await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
      ],
    })
    const jwe = await createTokenEncrypter({ recipient: identity.longForm }).encrypt(
      new Uint8Array(),
    )
    await expect(decryptToken({ decrypter: other, jwe })).rejects.toThrow(/^Unknown KEM key$/)
  })

  test('rejects a token with a tampered protected header', async () => {
    const identity = await createKEMRecipient()
    const parts = (
      await createTokenEncrypter({ recipient: identity.longForm }).encrypt(new Uint8Array())
    ).split('.')
    const header = b64uToJSON<Record<string, unknown>>(parts[0] ?? '')
    parts[0] = b64uFromJSON({ ...header, extra: 'tampered' })
    await expect(decryptToken({ decrypter: identity, jwe: parts.join('.') })).rejects.toThrow(
      /^aes-gcm: invalid tag$/,
    )
  })

  test.each([
    { change: { alg: 'bad' }, error: /^Unsupported JWE algorithm: bad$/ },
    { change: { enc: 'A128GCM' }, error: /^Unsupported JWE encryption: A128GCM$/ },
    { change: { kid: '' }, error: /^Invalid HPKE JWE header: ek and kid required$/ },
    { change: { ek: 'AA' }, error: /^Invalid X-Wing encapsulation length$/ },
  ])('rejects invalid HPKE headers $change', async ({ change, error }) => {
    const identity = await createKEMRecipient()
    const parts = (
      await createTokenEncrypter({ recipient: identity.longForm }).encrypt(new Uint8Array())
    ).split('.')
    const header = b64uToJSON<Record<string, unknown>>(parts[0] ?? '')
    parts[0] = b64uFromJSON({ ...header, ...change })
    await expect(decryptToken({ decrypter: identity, jwe: parts.join('.') })).rejects.toThrow(error)
  })
})

describe('createTokenEncrypter', () => {
  test('caches recipient public key across encrypt calls', async () => {
    const privateKey = ed25519.utils.randomSecretKey()
    const x25519Public = edToX25519Public(privateKey)

    const encrypter = createTokenEncrypter({ recipient: x25519Public, algorithm: 'X25519' })
    const decrypter = createKeyAgreementIdentity(privateKey)

    const plaintext = new TextEncoder().encode('test')
    const jwe1 = await encryptToken({ encrypter, plaintext })
    const jwe2 = await encryptToken({ encrypter, plaintext })

    expect(jwe1).not.toBe(jwe2)

    const d1 = await decryptToken({ decrypter, jwe: jwe1 })
    const d2 = await decryptToken({ decrypter, jwe: jwe2 })
    expect(new TextDecoder().decode(d1)).toBe('test')
    expect(new TextDecoder().decode(d2)).toBe('test')
  })
})

describe('decryptToken() error paths', () => {
  test('rejects JWE with wrong number of parts', async () => {
    const decrypter = createKeyAgreementIdentity(ed25519.utils.randomSecretKey())
    await expect(decryptToken({ decrypter, jwe: 'a.b.c' })).rejects.toThrow('Invalid JWE format')
    await expect(decryptToken({ decrypter, jwe: 'a.b.c.d' })).rejects.toThrow('Invalid JWE format')
    await expect(decryptToken({ decrypter, jwe: 'a.b.c.d.e.f' })).rejects.toThrow(
      'Invalid JWE format',
    )
  })

  test('rejects JWE with unsupported algorithm', async () => {
    const decrypter = createKeyAgreementIdentity(ed25519.utils.randomSecretKey())
    const header = { alg: 'RSA-OAEP', enc: 'A256GCM', epk: { kty: 'RSA', crv: '', x: '' } }
    const encodedHeader = b64uFromJSON(header as unknown as Record<string, unknown>)
    const jwe = `${encodedHeader}..AAAA.BBBB.CCCC`
    await expect(decryptToken({ decrypter, jwe })).rejects.toThrow('Unsupported JWE algorithm')
  })

  test('rejects JWE with unsupported encryption', async () => {
    const decrypter = createKeyAgreementIdentity(ed25519.utils.randomSecretKey())
    const header = { alg: 'ECDH-ES', enc: 'A128GCM', epk: { kty: 'OKP', crv: 'X25519', x: '' } }
    const encodedHeader = b64uFromJSON(header as unknown as Record<string, unknown>)
    const jwe = `${encodedHeader}..AAAA.BBBB.CCCC`
    await expect(decryptToken({ decrypter, jwe })).rejects.toThrow('Unsupported JWE encryption')
  })
})

describe('createTokenEncrypter() error paths', () => {
  test('rejects Uint8Array recipient with unsupported algorithm', () => {
    const key = new Uint8Array(32)
    expect(() => createTokenEncrypter({ recipient: key, algorithm: 'RSA' as never })).toThrow(
      'Unsupported algorithm',
    )
  })
})

describe('decryptToken() with a FullIdentity', () => {
  test('decrypts JWE encrypted to identity DID', async () => {
    const privateKey = randomPrivateKey()
    const identity = createFullIdentity({ privateKey })
    const encrypter = createTokenEncrypter({
      recipient: edToX25519Public(privateKey),
      algorithm: 'X25519',
    })
    const plaintext = new TextEncoder().encode('hello world')
    const jwe = await encrypter.encrypt(plaintext)
    const decrypted = await decryptToken({ decrypter: identity, jwe })
    expect(decrypted).toEqual(plaintext)
  })
})

test.each([1, 2, 3, 4])('rejects corruption in JWE segment %i', async (segment) => {
  const identity = await createKEMRecipient()
  const parts = (
    await createTokenEncrypter({ recipient: identity.longForm }).encrypt(new Uint8Array([42]))
  ).split('.')
  const bytes = fromB64U(parts[segment] ?? '')
  bytes[0] = (bytes[0] ?? 0) ^ 1
  parts[segment] = toB64U(bytes)
  await expect(decryptToken({ decrypter: identity, jwe: parts.join('.') })).rejects.toThrow(
    /^aes-gcm: invalid tag$/,
  )
})

test('HPKE decrypts through a KEMIdentity with no agreeKey method', async () => {
  const identity = await createKEMRecipient()
  const jwe = await createTokenEncrypter({ recipient: identity.longForm }).encrypt(
    new Uint8Array([42]),
  )
  const calls: Array<{ enc: Uint8Array; key: string }> = []
  const decrypter: KEMIdentity = {
    id: identity.id,
    async decapsulate(params) {
      calls.push(params)
      return identity.decapsulate(params)
    },
  }
  expect(await decryptToken({ decrypter, jwe })).toEqual(new Uint8Array([42]))
  expect(calls).toHaveLength(1)
  expect(calls[0]?.key).toBe(getAgreementKey(identity.doc)?.encoded)
  expect(calls[0]?.enc).toHaveLength(1120)
})
