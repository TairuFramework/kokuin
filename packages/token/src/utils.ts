import { b64uFromJSON, b64uToJSON, canonicalStringify } from '@sozai/json'

import { TokenErrors } from './error-registry.js'
import type { SignedToken, Token } from './types.js'

export function stringifyToken(token: Token): string {
  if (token.signature != null) {
    return `${getVerifiableData(token as SignedToken)}.${token.signature}`
  }
  return `${b64uFromJSON(token.header)}.${b64uFromJSON(token.payload)}`
}

export function decodeSignedToken<
  Payload extends Record<string, unknown> = Record<string, unknown>,
>(token: string): SignedToken<Payload> {
  const [header, payload, signature, ...rest] = token.split('.')
  if (!header || !payload || !signature || rest.length > 0) {
    throw TokenErrors.create('INVALID_TOKEN', {
      message: 'Invalid token format: expected 3 parts separated by dots',
    })
  }
  return {
    data: `${header}.${payload}`,
    header: b64uToJSON(header),
    payload: b64uToJSON(payload),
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
