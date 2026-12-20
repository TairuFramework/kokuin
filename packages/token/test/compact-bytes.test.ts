import { fromUTF, toB64U } from '@sozai/codec'
import { expect, test } from 'vitest'

import { randomIdentity } from '../src/identity.js'
import { decodeSignedToken, stringifyToken, verifyToken } from '../src/index.js'

test('compact encoding retains noncanonical signed bytes and rejects changed objects', async () => {
  const identity = randomIdentity()
  const header = { typ: 'JWT' as const, alg: identity.alg }
  const payload = { typ: 'request', prc: 'echo', iss: identity.id, value: 'original' }
  const data = `${toB64U(fromUTF(JSON.stringify(header, null, 2)))}.${toB64U(fromUTF(JSON.stringify(payload, null, 2)))}`
  const { ed25519 } = await import('@noble/curves/ed25519.js')
  const signature = toB64U(ed25519.sign(fromUTF(data), identity.privateKey))
  const token = { header, payload, data, signature }
  expect(stringifyToken(token)).toBe(`${data}.${signature}`)
  await expect(
    verifyToken({ token: decodeSignedToken(stringifyToken(token)), keyPurpose: 'write' }),
  ).resolves.toHaveProperty('data', data)
  expect(() => stringifyToken({ ...token, header: { ...header, kid: '#changed' } })).toThrow(
    'data does not match',
  )
  expect(() => stringifyToken({ ...token, payload: { ...payload, value: 'tampered' } })).toThrow(
    'data does not match',
  )
})
