import { decodeSignedToken } from '@kokuin/token'

export function tokenObject(token: string): Record<string, unknown> {
  return JSON.parse(JSON.stringify(decodeSignedToken(token)))
}
