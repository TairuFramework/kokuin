import { createIdentity, getAgreementKey, type KEMIdentity, randomIdentity } from '@kokuin/token'
import { fromB64U, toB64U } from '@sozai/codec'
import { b64uFromJSON, b64uToJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import { createTokenEncrypter, decryptToken, encryptToken } from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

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
      didMethod: 'key',
      keys: [{ purpose: 'write', alg: 'EdDSA' }],
    })
    expect(() => createTokenEncrypter({ recipient: identity.longForm })).toThrow(identity.longForm)
  })

  test('rejects a token whose kid the decrypter does not hold', async () => {
    const identity = await createKEMRecipient()
    const other = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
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

describe('decryptToken() error paths', () => {
  test('rejects JWE with wrong number of parts', async () => {
    const decrypter = await createKEMRecipient()
    await expect(decryptToken({ decrypter, jwe: 'a.b.c' })).rejects.toThrow('Invalid JWE format')
    await expect(decryptToken({ decrypter, jwe: 'a.b.c.d' })).rejects.toThrow('Invalid JWE format')
    await expect(decryptToken({ decrypter, jwe: 'a.b.c.d.e.f' })).rejects.toThrow(
      'Invalid JWE format',
    )
  })

  test('rejects JWE with unsupported algorithm', async () => {
    const decrypter = await createKEMRecipient()
    const header = { alg: 'RSA-OAEP', enc: 'A256GCM', epk: { kty: 'RSA', crv: '', x: '' } }
    const encodedHeader = b64uFromJSON(header as unknown as Record<string, unknown>)
    const jwe = `${encodedHeader}..AAAA.BBBB.CCCC`
    await expect(decryptToken({ decrypter, jwe })).rejects.toThrow('Unsupported JWE algorithm')
  })

  test('rejects JWE with unsupported encryption', async () => {
    const decrypter = await createKEMRecipient()
    const header = { alg: 'HPKE-XWING-SHA512-A256GCM-KE', enc: 'A128GCM' }
    const encodedHeader = b64uFromJSON(header as unknown as Record<string, unknown>)
    const jwe = `${encodedHeader}..AAAA.BBBB.CCCC`
    await expect(decryptToken({ decrypter, jwe })).rejects.toThrow('Unsupported JWE encryption')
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

test('HPKE decrypts through a KEMIdentity', async () => {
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
