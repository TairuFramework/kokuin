import { ed25519 } from '@noble/curves/ed25519.js'
import { toB64U } from '@sozai/codec'

export type BrowserKeyRecord = {
  suite: 'Ed25519'
  signing: CryptoKey
  agreementSecret: Uint8Array
  publicKey: Uint8Array
}

export type LegacyES256Record = CryptoKeyPair

export type StoredKeyRecord = BrowserKeyRecord | LegacyES256Record

export function isLegacyES256Record(record: StoredKeyRecord): record is LegacyES256Record {
  return (record as BrowserKeyRecord).suite !== 'Ed25519'
}

export async function assertEd25519Available(): Promise<void> {
  try {
    await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
  } catch (cause) {
    throw new Error(
      'WebCrypto does not support Ed25519, which @kokuin/browser requires (Chrome 137+, ' +
        'Firefox 130+, Safari 17+). Refusing to fall back to another curve: it would mint a ' +
        'different DID for the same keyID.',
      { cause },
    )
  }
}

export async function generateKeyRecord(): Promise<BrowserKeyRecord> {
  await assertEd25519Available()

  const seed = ed25519.utils.randomSecretKey()
  const publicKey = ed25519.getPublicKey(seed)
  const agreementSecret = ed25519.utils.toMontgomerySecret(seed)

  try {
    const signing = await globalThis.crypto.subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', d: toB64U(seed), x: toB64U(publicKey) },
      { name: 'Ed25519' },
      false,
      ['sign'],
    )
    return { suite: 'Ed25519', signing, agreementSecret, publicKey }
  } finally {
    seed.fill(0)
  }
}

function ecPointCompress(x: Uint8Array, y: Uint8Array): Uint8Array {
  const out = new Uint8Array(x.length + 1)
  out[0] = 2 + ((y[y.length - 1] ?? 0) & 1)
  out.set(x, 1)
  return out
}

export async function getES256PublicKey(keyPair: CryptoKeyPair): Promise<Uint8Array> {
  const rawKey = await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey)
  return ecPointCompress(new Uint8Array(rawKey.slice(1, 33)), new Uint8Array(rawKey.slice(33, 65)))
}
