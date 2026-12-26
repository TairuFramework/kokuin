import { b64uFromJSON, b64uToJSON, canonicalStringify } from '@sozai/json'
import { isType } from '@sozai/schema'

import { TokenErrors } from './error-registry.js'
import { validateSignedHeader, validateSignedPayload } from './schemas.js'
import type { SignedToken, Token } from './types.js'

export function stringifyToken(token: Token): string {
  if (token.signature != null) {
    return `${getVerifiableData(token as SignedToken)}.${token.signature}`
  }
  return `${b64uFromJSON(token.header)}.${b64uFromJSON(token.payload)}`
}

type TokenPart = 'header' | 'payload'

/** @internal */
export function decodeTokenPart(encoded: string, part: TokenPart): unknown {
  try {
    return b64uToJSON<unknown>(encoded)
  } catch {
    // biome-ignore lint/style/useErrorCause: The cause can hold text of the token.
    throw invalidTokenPart(part)
  }
}

/** @internal */
export function invalidTokenPart(part: TokenPart): Error {
  return TokenErrors.create('INVALID_TOKEN', { message: `Invalid token: malformed ${part}` })
}

/** @internal */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function decodeSignedToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>(token: string): SignedToken<Payload> {
  const [encodedHeader, encodedPayload, signature, ...rest] = token.split('.')
  if (!encodedHeader || !encodedPayload || !signature || rest.length > 0) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token format: expected 3 parts separated by dots',
    })
  }
  const header = decodeTokenPart(encodedHeader, 'header')
  if (!isType(validateSignedHeader, header)) throw invalidTokenPart('header')
  const payload = decodeTokenPart(encodedPayload, 'payload')
  if (!isType(validateSignedPayload, payload)) throw invalidTokenPart('payload')
  return {
    data: `${encodedHeader}.${encodedPayload}`,
    header,
    payload,
    signature,
  } as SignedToken<Payload>
}

export function matchesVerifiableData(
  token: SignedToken<Record<string, unknown>>,
  data: string,
): boolean {
  if (data === `${b64uFromJSON(token.header)}.${b64uFromJSON(token.payload)}`) {
    return true
  }
  const [headerPart, payloadPart, extra] = data.split('.')
  if (headerPart === undefined || payloadPart === undefined || extra !== undefined) {
    return false
  }
  try {
    return (
      canonicalStringify(b64uToJSON(headerPart)) === canonicalStringify(token.header) &&
      canonicalStringify(b64uToJSON(payloadPart)) === canonicalStringify(token.payload)
    )
  } catch {
    return false
  }
}

export function getVerifiableData(token: SignedToken<Record<string, unknown>>): string {
  const data = token.data
  if (data == null) {
    return `${b64uFromJSON(token.header)}.${b64uFromJSON(token.payload)}`
  }
  if (typeof data === 'string' && matchesVerifiableData(token, data)) {
    return data
  }
  throw TokenErrors.create('INVALID_TOKEN', {
    message: 'Invalid token: data does not match header and payload',
  })
}
