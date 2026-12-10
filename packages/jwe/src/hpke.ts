import { gcm } from '@noble/ciphers/aes.js'
import { expand } from '@noble/hashes/hkdf.js'
import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@sozai/bytes'

const encoder = new TextEncoder()
const EMPTY = new Uint8Array()
export const JOSE_HPKE_INFO = concatBytes([
  encoder.encode('JOSE-HPKE rcpt'),
  new Uint8Array([0xff]),
  encoder.encode('A256GCM'),
  new Uint8Array([0xff]),
])

export type HPKEKeyScheduleParams = {
  sharedSecret: Uint8Array
  info?: Uint8Array
  kemID?: number
}

export type HPKEKeySchedule = {
  key: Uint8Array
  baseNonce: Uint8Array
  exporterSecret: Uint8Array
}

type HPKELabeledExtractParams = { salt: Uint8Array; label: string; ikm: Uint8Array }

export function hpkeKeySchedule({
  sharedSecret,
  info = JOSE_HPKE_INFO,
  kemID = 0x647a,
}: HPKEKeyScheduleParams): HPKEKeySchedule {
  const suiteID = concatBytes([
    encoder.encode('HPKE'),
    new Uint8Array([kemID >> 8, kemID & 0xff, 0x00, 0x03, 0x00, 0x02]),
  ])
  const prefix = concatBytes([encoder.encode('HPKE-v1'), suiteID])
  const extract = ({ salt, label, ikm }: HPKELabeledExtractParams): Uint8Array =>
    hmac(sha512, salt, concatBytes([prefix, encoder.encode(label), ikm]))
  const labeledExpand = (label: string, length: number): Uint8Array =>
    expand(
      sha512,
      secret,
      concatBytes([
        new Uint8Array([length >> 8, length & 0xff]),
        prefix,
        encoder.encode(label),
        context,
      ]),
      length,
    )
  const context = concatBytes([
    new Uint8Array([0]),
    extract({ salt: EMPTY, label: 'psk_id_hash', ikm: EMPTY }),
    extract({ salt: EMPTY, label: 'info_hash', ikm: info }),
  ])
  const secret = extract({ salt: sharedSecret, label: 'secret', ikm: EMPTY })
  return {
    key: labeledExpand('key', 32),
    baseNonce: labeledExpand('base_nonce', 12),
    exporterSecret: labeledExpand('exp', 64),
  }
}

export type HPKESealParams = { sharedSecret: Uint8Array; plaintext: Uint8Array }
export type HPKEOpenParams = { sharedSecret: Uint8Array; ciphertext: Uint8Array }

export function hpkeSeal({ sharedSecret, plaintext }: HPKESealParams): Uint8Array {
  const { key, baseNonce } = hpkeKeySchedule({ sharedSecret })
  return gcm(key, baseNonce, EMPTY).encrypt(plaintext)
}

export function hpkeOpen({ sharedSecret, ciphertext }: HPKEOpenParams): Uint8Array {
  const { key, baseNonce } = hpkeKeySchedule({ sharedSecret })
  return gcm(key, baseNonce, EMPTY).decrypt(ciphertext)
}
