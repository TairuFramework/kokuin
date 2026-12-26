import { randomIdentity, stringifyToken } from '@kokuin/token'
import { b64uFromUTF, fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import {
  createTokenEncrypter,
  decryptToken,
  encryptToken,
  unwrapEnvelope,
  wrapEnvelope,
} from '../src/index.js'
import { createKEMRecipient } from './kem-fixture.js'

const TEXT = 'visible-input-text'

async function refusal(result: Promise<unknown>): Promise<Error> {
  const error = await result.then(
    () => new Error('Expected a refusal'),
    (reason: unknown) => reason,
  )
  if (!(error instanceof Error)) throw new Error('Expected an error')
  expect(`${error.stack}${String(error.cause)}`).not.toContain(TEXT)
  return error
}

describe('decryptToken()', () => {
  test.each([
    ['null', b64uFromUTF('null')],
    ['an array', b64uFromUTF(`["${TEXT}"]`)],
    ['a number', b64uFromUTF('42')],
    ['not JSON', b64uFromUTF(`${TEXT}{`)],
    ['wrong UTF-8', toB64U(new Uint8Array([123, 34, 255, 34, 125]))],
    ['wrong base64url', '!!!!'],
    ['nested deeper than 128', b64uFromUTF(`{"x":${'['.repeat(129)}${']'.repeat(129)}}`)],
  ])('refuses a header that is %s', async (_, header) => {
    const decrypter = await createKEMRecipient()
    const jwe = await createTokenEncrypter({ recipient: decrypter.longForm }).encrypt(fromUTF('x'))
    const changed = [header, ...jwe.split('.').slice(1)].join('.')
    const error = await refusal(decryptToken({ decrypter, jwe: changed }))
    expect(error.message).toBe('Invalid JWE header')
  })

  test.each([
    [{ alg: TEXT, enc: 'A256GCM' }, 'Unsupported JWE algorithm'],
    [{ alg: 'HPKE-XWING-SHA512-A256GCM-KE', enc: TEXT }, 'Unsupported JWE encryption'],
  ])('names no value of the header %o', async (header, message) => {
    const decrypter = await createKEMRecipient()
    const jwe = `${b64uFromJSON(header)}.AA.AA.AA.AA`
    expect((await refusal(decryptToken({ decrypter, jwe }))).message).toBe(message)
  })
})

describe('unwrapEnvelope()', () => {
  async function envelopeOf(plaintext: Uint8Array) {
    const decrypter = await createKEMRecipient()
    const encrypter = createTokenEncrypter({ recipient: decrypter.longForm })
    const jwe = await encryptToken({ encrypter, plaintext })
    const signed = await randomIdentity().signToken({ payload: { jwe } })
    return { message: stringifyToken(signed), decrypter }
  }

  test('keeps every field of the encrypted payload', async () => {
    const decrypter = await createKEMRecipient()
    const payload = { typ: 'event', unknown: { list: [1, null] } }
    const message = await wrapEnvelope({
      mode: 'jwe-in-jws',
      payload,
      signer: randomIdentity(),
      encrypter: createTokenEncrypter({ recipient: decrypter.longForm }),
    })
    expect(await unwrapEnvelope({ message, decrypter })).toEqual({ payload, mode: 'jwe-in-jws' })
  })

  test.each([
    ['null', fromUTF('null')],
    ['an array', fromUTF(`["${TEXT}"]`)],
    ['not JSON', fromUTF(`${TEXT}{`)],
    ['wrong UTF-8', new Uint8Array([123, 34, 255, 34, 58, 49, 125])],
    ['nested deeper than 128', fromUTF(`{"x":${'['.repeat(129)}${']'.repeat(129)}}`)],
  ])('refuses an encrypted payload that is %s', async (_, plaintext) => {
    const error = await refusal(unwrapEnvelope(await envelopeOf(plaintext)))
    expect(error.message).toBe('Invalid envelope payload')
  })

  test('encrypts a payload nested 128 levels deep and refuses a deeper one', async () => {
    const decrypter = await createKEMRecipient()
    const signer = randomIdentity()
    const encrypter = createTokenEncrypter({ recipient: decrypter.longForm })
    const nestedTo = (depth: number): Record<string, unknown> => {
      return { list: JSON.parse(`${'['.repeat(depth - 1)}${']'.repeat(depth - 1)}`) }
    }
    const payload = nestedTo(128)
    const message = await wrapEnvelope({ mode: 'jwe-in-jws', payload, signer, encrypter })
    expect(await unwrapEnvelope({ message, decrypter })).toEqual({ payload, mode: 'jwe-in-jws' })
    await expect(
      wrapEnvelope({ mode: 'jwe-in-jws', payload: nestedTo(129), signer, encrypter }),
    ).rejects.toThrow('Invalid envelope payload')
  })
})
