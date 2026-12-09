export const DEFAULT_MAX_DOC_SIZE = 4 * 1024
export const JSON_MULTICODEC = new Uint8Array([0x80, 0x04])
export const PEER4_PREFIX = 'did:peer:4'
export const PEER4_MAX_HASH_ENCODED = 64

const BASE58_EXPANSION = 1.3658

export function getPeer4MaxEncodedDocLength(maxDocSize: number = DEFAULT_MAX_DOC_SIZE): number {
  return Math.ceil((maxDocSize + JSON_MULTICODEC.length) * BASE58_EXPANSION) + 8
}

export const MAX_PEER4_LONG_FORM_LENGTH =
  PEER4_PREFIX.length + PEER4_MAX_HASH_ENCODED + 1 + getPeer4MaxEncodedDocLength()
