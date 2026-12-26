import { b64uFromUTF, fromB64U, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import { TokenErrors } from '../src/error-registry.js'
import { createSigningIdentity, type SigningIdentity } from '../src/identity.js'
import {
  assertTimeClaimsValid,
  createUnsignedToken,
  decodeSignedToken,
  stringifyToken,
  verifyToken,
} from '../src/index.js'
import { encodeMultibase, multihashSHA256 } from '../src/multibase.js'
import { decodePeer4, encodePeer4, validatePeer4LongForm } from '../src/peer4.js'
import { signToken } from '../src/token.js'
import matrix from './fixtures/payload-matrix.json' with { type: 'json' }
import golden from './golden/tokens.json' with { type: 'json' }

const TEXT = 'visible-input-text'
const signer: SigningIdentity = createSigningIdentity({ privateKey: new Uint8Array(32).fill(7) })
const nested = `${'['.repeat(129)}${']'.repeat(129)}`

function errorOf(run: () => unknown): unknown {
  try {
    run()
  } catch (error) {
    return error
  }
  throw new Error('Expected a refusal')
}

function textOf(error: unknown): string {
  if (!(error instanceof Error)) return String(error)
  const value = 'value' in error ? JSON.stringify(error.value) : ''
  const nestedErrors = error instanceof AggregateError ? error.errors.map(textOf).join() : ''
  return `${error.message}${error.stack}${value}${nestedErrors}${error.cause == null ? '' : textOf(error.cause)}`
}

function expectInvalid(error: unknown): void {
  expect(TokenErrors.isDirect(error, 'INVALID_TOKEN')).toBe(true)
  expect(textOf(error)).not.toContain(TEXT)
}

async function signedParts(
  payload: Record<string, unknown> = {},
): Promise<{ header: string; payload: string; signature: string }> {
  const raw = stringifyToken(await signToken({ signer, token: createUnsignedToken({ payload }) }))
  const [header, encoded, signature] = raw.split('.')
  if (header == null || encoded == null || signature == null) throw new Error('Missing token part')
  return { header, payload: encoded, signature }
}

async function signRaw(header: string, payload: string): Promise<string> {
  const { ed25519 } = await import('@noble/curves/ed25519.js')
  const data = `${header}.${payload}`
  const signature = ed25519.sign(new TextEncoder().encode(data), new Uint8Array(32).fill(7))
  return `${data}.${toB64U(signature)}`
}

const brokenParts: Array<[string, string]> = [
  ['a number', b64uFromUTF('42')],
  ['an array', b64uFromUTF(`["${TEXT}"]`)],
  ['null', b64uFromUTF('null')],
  ['text that is not JSON', b64uFromUTF(`${TEXT}{`)],
  ['wrong UTF-8', toB64U(new Uint8Array([123, 34, 255, 34, 125]))],
  ['wrong base64url', '!!!!'],
  ['nesting deeper than 128', b64uFromUTF(`{"iss":"${signer.id}","x":${nested}}`)],
]

describe('decodeSignedToken()', () => {
  test('keeps the parsed objects and claims it does not know', async () => {
    const parts = await signedParts({ jti: 'one', extra: { list: [1, null] } })
    const decoded = decodeSignedToken(`${parts.header}.${parts.payload}.${parts.signature}`)
    expect(decoded.payload).toEqual({ iss: signer.id, jti: 'one', extra: { list: [1, null] } })
    expect(stringifyToken(decoded)).toBe(`${parts.header}.${parts.payload}.${parts.signature}`)
  })

  test.each(Object.entries(matrix.tokens))('reads the %s fixture token', (_, raw) => {
    expect(stringifyToken(decodeSignedToken(raw))).toBe(raw)
  })

  test('reads every golden token with an issuer unless its key ID is not text', () => {
    const tokens = JSON.stringify(golden).match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/g) ?? []
    const read = (part: string): Record<string, unknown> =>
      JSON.parse(new TextDecoder().decode(fromB64U(part)))
    let decoded = 0
    let refused = 0
    for (const raw of tokens) {
      const [header, claims] = raw
        .split('.')
        .slice(0, 2)
        .map((part) => read(part))
      if (header == null || claims == null || !('iss' in claims)) continue
      if ('kid' in header && typeof header.kid !== 'string') {
        expectInvalid(errorOf(() => decodeSignedToken(raw)))
        refused++
      } else {
        expect(stringifyToken(decodeSignedToken(raw))).toBe(raw)
        decoded++
      }
    }
    expect(decoded).toBeGreaterThan(5)
    expect(refused).toBe(4)
  })

  test.each(brokenParts)('refuses a payload that is %s', async (_, payload) => {
    const { header, signature } = await signedParts()
    expectInvalid(errorOf(() => decodeSignedToken(`${header}.${payload}.${signature}`)))
  })

  test.each(brokenParts)('refuses a header that is %s', async (_, header) => {
    const { payload, signature } = await signedParts()
    expectInvalid(errorOf(() => decodeSignedToken(`${header}.${payload}.${signature}`)))
  })

  test.each([
    { typ: 'JWT' },
    { typ: TEXT, alg: 'EdDSA' },
    { typ: 'JWT', alg: 'none' },
    { typ: 'JWT', alg: TEXT },
    { typ: 'JWT', alg: 'EdDSA', kid: 42 },
  ])('refuses the header %o', async (header) => {
    const { payload, signature } = await signedParts()
    expectInvalid(
      errorOf(() => decodeSignedToken(`${b64uFromJSON(header)}.${payload}.${signature}`)),
    )
  })

  test.each([
    {},
    { iss: 42 },
    { iss: null },
    { iss: signer.id, sub: [TEXT] },
    { iss: signer.id, aud: 42 },
    { iss: signer.id, cap: [42] },
    { iss: signer.id, exp: TEXT },
    { iss: signer.id, nbf: null },
    { iss: signer.id, iat: '1700000000' },
  ])('refuses the claims %o', async (claims) => {
    const { header, signature } = await signedParts()
    expectInvalid(
      errorOf(() => decodeSignedToken(`${header}.${b64uFromJSON(claims)}.${signature}`)),
    )
  })
})

describe('verifyToken()', () => {
  async function refusal(token: string, allowUnsigned = false): Promise<unknown> {
    return await verifyToken({ token, keyPurpose: 'write', allowUnsigned }).then(
      () => {
        throw new Error('Expected a refusal')
      },
      (error: unknown) => error,
    )
  }

  test.each(brokenParts)('refuses a header that is %s', async (_, header) => {
    const { payload } = await signedParts()
    expectInvalid(await refusal(await signRaw(header, payload)))
  })

  test.each(brokenParts.slice(3))('refuses a payload that is %s', async (_, payload) => {
    const { header } = await signedParts()
    expectInvalid(await refusal(await signRaw(header, payload)))
  })

  test('reports claims of a wrong shape without their values', async () => {
    const { header } = await signedParts()
    const error = await refusal(
      await signRaw(header, b64uFromJSON({ iss: signer.id, sub: [TEXT] })),
    )
    expect(error).toMatchObject({
      name: 'AggregateError',
      message: 'Validation failed for schema object (/sub type)',
      value: undefined,
    })
    expect(textOf(error)).not.toContain(TEXT)
  })

  test('refuses a key ID that is not a string', async () => {
    const { payload } = await signedParts()
    const header = b64uFromJSON({ typ: 'JWT', alg: 'EdDSA', kid: { [TEXT]: true } })
    expectInvalid(await refusal(await signRaw(header, payload)))
  })

  test('refuses a signature that is not base64url', async () => {
    const { header, payload } = await signedParts()
    expectInvalid(await refusal(`${header}.${payload}.!!!!`))
  })

  test.each([
    ...brokenParts,
    ['an expiry that is text', b64uFromJSON({ exp: TEXT })] as [string, string],
  ])('refuses an unsigned payload that is %s', async (_, payload) => {
    const header = b64uFromJSON({ typ: 'JWT', alg: 'none' })
    expectInvalid(await refusal(`${header}.${payload}.`, true))
  })

  test('refuses a signed token object whose signature is not a string', async () => {
    const signed = await signToken({ signer, token: createUnsignedToken({ payload: {} }) })
    const token: unknown = { ...signed, signature: 42 }
    await expect(
      verifyToken({ token: token as typeof signed, keyPurpose: 'write' }),
    ).rejects.toMatchObject({ reason: 'UNSUPPORTED_TOKEN' })
  })
})

test('time claims must be numbers when they are present', () => {
  const payload: unknown = { exp: '4102444800' }
  expectInvalid(
    errorOf(() => assertTimeClaimsValid({ payload: payload as Record<string, number> })),
  )
  assertTimeClaimsValid({ payload: { exp: 4_102_444_800, nbf: undefined } })
})

describe('did:peer:4 documents', () => {
  function longFormOf(content: Uint8Array): string {
    const encoded = encodeMultibase(new Uint8Array([128, 4, ...content]))
    const hash = encodeMultibase(multihashSHA256(new TextEncoder().encode(encoded)))
    return `did:peer:4${hash}:${encoded}`
  }

  test('reads the same document from the encoded form and from the memo', () => {
    const { longForm, doc } = encodePeer4(matrix.doc)
    expect(decodePeer4({ longForm }).doc).toEqual(doc)
    expect(decodePeer4({ longForm }).doc).toEqual(doc)
  })

  test('refuses text that is not JSON without quoting it', () => {
    const longForm = longFormOf(new TextEncoder().encode(`${TEXT}{`))
    const direct = errorOf(() => decodePeer4({ longForm }))
    expect(direct).toMatchObject({ message: 'did:peer:4 doc is not valid JSON' })
    const wrapped = errorOf(() => validatePeer4LongForm(longForm))
    expect(wrapped).toMatchObject({ reason: 'ISSUER_RESOLUTION_FAILED' })
    expect(textOf(direct) + textOf(wrapped)).not.toContain(TEXT)
  })
})
