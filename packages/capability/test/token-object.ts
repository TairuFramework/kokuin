import { decodeSignedToken, type SignedToken } from '@kokuin/token'
import { b64uToJSON } from '@sozai/json'

export function tokenObject(token: string): Record<string, unknown> {
  return JSON.parse(JSON.stringify(decodeSignedToken(token)))
}

export function splitToken<Payload extends Record<string, unknown>>(
  token: string,
): SignedToken<Payload> {
  const [header, payload, signature] = token.split('.')
  if (header == null || payload == null || signature == null) throw new Error('Not a signed token')
  return {
    header: b64uToJSON(header),
    payload: b64uToJSON(payload),
    signature,
    data: `${header}.${payload}`,
  }
}
