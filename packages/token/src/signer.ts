import { ed25519 } from '@noble/curves/ed25519.js'
import { fromB64, toB64 } from '@sozai/codec'

export { fromB64 as decodePrivateKey, toB64 as encodePrivateKey }

export const randomPrivateKey = ed25519.utils.randomSecretKey
