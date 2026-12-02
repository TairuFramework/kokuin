import { decodeSignedToken } from '@kokuin/token'

/**
 * `token` decoded to an object, as a received JSON payload would carry it: token-shaped, but not a
 * compact token string.
 */
export function tokenObject(token: string): Record<string, unknown> {
  return JSON.parse(JSON.stringify(decodeSignedToken(token)))
}
