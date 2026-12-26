import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import {
  AGREEMENT_KEY_ALGORITHM,
  type AgreementKey,
  createUnsignedToken,
  type DIDMethodResolver,
  decodePeer4,
  findMethodResolver,
  getAgreementKey,
  getPeer4ShortForm,
  isControllerDID,
  isKEMIdentity,
  isPeer4DID,
  isShortPeer4DID,
  isUnsignedToken,
  type KEMIdentity,
  type MethodRegistry,
  type SigningIdentity,
  stringifyToken,
  type Verifiers,
  verifyToken,
  type YieldOptions,
} from '@kokuin/token'
import { gcm } from '@noble/ciphers/aes.js'
import { randomBytes } from '@noble/ciphers/utils.js'
import { concatBytes } from '@sozai/bytes'
import { fromB64U, toB64U, toUTF } from '@sozai/codec'
import { b64uFromJSON, b64uToJSON, parse } from '@sozai/json'

import { hpkeOpen, hpkeSeal } from './hpke.js'

const HPKE_ALG = 'HPKE-XWING-SHA512-A256GCM-KE'

export type HPKEJWEHeader = { alg: string; enc: string; ek: string; kid: string }

export type TokenEncrypter = {
  recipientID?: string
  encrypt(plaintext: Uint8Array): Promise<string>
}

export type EncapsulationResult = { sharedSecret: Uint8Array; enc: Uint8Array; key: string }
export type EncapsulateToParams = {
  recipient: string
  methods?: DIDMethodResolver
  crypto?: CryptoProvider
}

function resolveXWingPeer(recipient: string): AgreementKey {
  if (!isPeer4DID(recipient)) {
    throw new Error(
      `Cannot encrypt to ${recipient}: requires a long-form did:peer:4 X-Wing recipient`,
    )
  }
  if (isShortPeer4DID(recipient)) {
    throw new Error(
      `Cannot encrypt to a did:peer:4 short form: ${recipient}. Pass the long form, which carries the document.`,
    )
  }
  const { doc } = decodePeer4({ longForm: recipient })
  const key = getAgreementKey(doc)
  if (key == null || key.alg !== AGREEMENT_KEY_ALGORITHM) {
    throw new Error(`Recipient publishes no X-Wing keyAgreement key: ${recipient}`)
  }
  return key
}

async function resolveXWingRecipient({
  recipient,
  methods,
}: EncapsulateToParams): Promise<AgreementKey> {
  if (!isControllerDID(recipient)) return resolveXWingPeer(recipient)
  if (methods?.method !== 'kokuin' || methods.resolveAgreementKey == null) {
    throw new Error(`Cannot encrypt to ${recipient}: no resolver supporting key agreement`)
  }
  const keys = await methods.resolveAgreementKey(recipient)
  const key = keys.find((entry) => entry.alg === AGREEMENT_KEY_ALGORITHM)
  if (key == null || key.publicKey.length !== 1216 || !key.encoded) {
    throw new Error(`Cannot encrypt to ${recipient}: no supported X-Wing key agreement key`)
  }
  return key
}

async function encapsulateKey(
  key: AgreementKey,
  crypto: CryptoProvider,
): Promise<EncapsulationResult> {
  if (crypto.xwingEncapsulate == null)
    throw new Error('Crypto provider does not support X-Wing encapsulation')
  const result = await crypto.xwingEncapsulate({
    publicKey: key.publicKey,
    randomness: randomBytes(64),
  })
  return { ...result, key: key.encoded }
}

export async function encapsulateTo({
  recipient,
  methods,
  crypto = nobleCrypto,
}: EncapsulateToParams): Promise<EncapsulationResult> {
  return encapsulateKey(await resolveXWingRecipient({ recipient, methods }), crypto)
}

function createHPKEEncrypter(params: {
  key: AgreementKey
  recipientID: string
  crypto?: CryptoProvider
}): TokenEncrypter {
  const { key, recipientID, crypto = nobleCrypto } = params
  return {
    recipientID,
    async encrypt(plaintext) {
      const { sharedSecret, enc } = await encapsulateKey(key, crypto)
      const cek = randomBytes(32)
      const encryptedKey = hpkeSeal({ sharedSecret, plaintext: cek })
      const header: HPKEJWEHeader = {
        alg: HPKE_ALG,
        enc: 'A256GCM',
        ek: toB64U(enc),
        kid: key.encoded,
      }
      const encodedHeader = b64uFromJSON(header)
      const iv = randomBytes(12)
      const ciphertext = gcm(cek, iv, new TextEncoder().encode(encodedHeader)).encrypt(plaintext)
      return [
        encodedHeader,
        toB64U(encryptedKey),
        toB64U(iv),
        toB64U(ciphertext.subarray(0, -16)),
        toB64U(ciphertext.subarray(-16)),
      ].join('.')
    },
  }
}

export type CreateTokenEncrypterParams = { recipient: string }

export function createTokenEncrypter({ recipient }: CreateTokenEncrypterParams): TokenEncrypter {
  return createHPKEEncrypter({
    key: resolveXWingPeer(recipient),
    recipientID: getPeer4ShortForm(recipient),
  })
}

export type CreateTokenEncrypterAsyncParams = {
  recipient: string
  methods?: MethodRegistry | DIDMethodResolver
  crypto?: CryptoProvider
}

export async function createTokenEncrypterAsync({
  recipient,
  methods,
  crypto,
}: CreateTokenEncrypterAsyncParams): Promise<TokenEncrypter> {
  const resolver =
    methods == null
      ? undefined
      : 'method' in methods
        ? methods
        : findMethodResolver({ registry: methods, did: recipient })
  const key = await resolveXWingRecipient({ recipient, methods: resolver })
  return createHPKEEncrypter({
    key,
    recipientID: isPeer4DID(recipient) ? getPeer4ShortForm(recipient) : recipient,
    crypto,
  })
}

export type EncryptTokenParams = { encrypter: TokenEncrypter; plaintext: Uint8Array }

export async function encryptToken({ plaintext, encrypter }: EncryptTokenParams): Promise<string> {
  return encrypter.encrypt(plaintext)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function decodeRecord(decode: () => unknown, message: string): Record<string, unknown> {
  let value: unknown
  try {
    value = decode()
  } catch {
    // biome-ignore lint/style/useErrorCause: The cause can hold text of the message.
    throw new Error(message)
  }
  if (!isRecord(value)) throw new Error(message)
  return value
}

export type DecryptTokenParams = { decrypter: KEMIdentity; jwe: string }

export async function decryptToken({ jwe, decrypter }: DecryptTokenParams): Promise<Uint8Array> {
  const parts = jwe.split('.')
  if (parts.length !== 5) {
    throw new Error(`Invalid JWE format: expected 5 parts, got ${parts.length}`)
  }

  const [encodedHeader, encodedEncryptedKey, encodedIV, encodedCiphertext, encodedTag] = parts
  if (
    encodedHeader === undefined ||
    encodedIV === undefined ||
    encodedCiphertext === undefined ||
    encodedTag === undefined
  ) {
    throw new Error('Invalid JWE format: expected 5 parts separated by dots')
  }

  const header = decodeRecord(() => b64uToJSON<unknown>(encodedHeader), 'Invalid JWE header')
  if (header.alg === HPKE_ALG) {
    if (header.enc !== 'A256GCM') throw new Error('Unsupported JWE encryption')
    if (typeof header.kid !== 'string' || !header.kid || typeof header.ek !== 'string') {
      throw new Error('Invalid HPKE JWE header: ek and kid required')
    }
    if (!isKEMIdentity(decrypter))
      throw new Error('Decrypter does not support X-Wing decapsulation')
    const enc = fromB64U(header.ek)
    if (enc.length !== 1120) throw new Error('Invalid X-Wing encapsulation length')
    const encryptedKey = fromB64U(encodedEncryptedKey ?? '')
    const iv = fromB64U(encodedIV)
    const tag = fromB64U(encodedTag)
    if (encryptedKey.length !== 48 || iv.length !== 12 || tag.length !== 16)
      throw new Error('Invalid HPKE JWE key, IV or tag length')
    const sharedSecret = await decrypter.decapsulate({ enc, key: header.kid })
    const cek = hpkeOpen({ sharedSecret, ciphertext: encryptedKey })
    return gcm(cek, iv, new TextEncoder().encode(encodedHeader)).decrypt(
      concatBytes([fromB64U(encodedCiphertext), tag]),
    )
  }

  throw new Error('Unsupported JWE algorithm')
}

export type EnvelopeMode = 'plain' | 'jws' | 'jws-in-jwe' | 'jwe-in-jws'

export type UnwrappedEnvelope = {
  payload: Record<string, unknown>
  mode: EnvelopeMode
}

export type WrapOptions = YieldOptions & {
  signer?: SigningIdentity
  encrypter?: TokenEncrypter
  header?: Record<string, unknown>
}

export type UnwrapOptions = YieldOptions & {
  crypto?: CryptoProvider
  decrypter?: KEMIdentity
  verifiers?: Verifiers
}

export type WrapEnvelopeParams = {
  mode: EnvelopeMode
  payload: Record<string, unknown>
} & WrapOptions

export async function wrapEnvelope({
  payload,
  mode,
  ...options
}: WrapEnvelopeParams): Promise<string> {
  switch (mode) {
    case 'plain': {
      const token = createUnsignedToken({ payload, header: options.header })
      return `${stringifyToken(token)}.`
    }
    case 'jws': {
      if (options.signer == null) throw new Error('Signer required for jws mode')
      const token = await options.signer.signToken({
        embedLongForm: true,
        payload,
        header: options.header,
        yield: options.yield,
      })
      return stringifyToken(token)
    }
    case 'jws-in-jwe': {
      if (options.signer == null) throw new Error('Signer required for jws-in-jwe mode')
      if (options.encrypter == null) throw new Error('Encrypter required for jws-in-jwe mode')
      const signed = await options.signer.signToken({
        embedLongForm: true,
        payload,
        header: options.header,
        yield: options.yield,
      })
      const jwsString = stringifyToken(signed)
      return encryptToken({
        encrypter: options.encrypter,
        plaintext: new TextEncoder().encode(jwsString),
      })
    }
    case 'jwe-in-jws': {
      if (options.signer == null) throw new Error('Signer required for jwe-in-jws mode')
      if (options.encrypter == null) throw new Error('Encrypter required for jwe-in-jws mode')
      const serialized = JSON.stringify(payload)
      decodeRecord(() => parse(serialized), 'Invalid envelope payload')
      const plaintext = new TextEncoder().encode(serialized)
      const jwe = await encryptToken({ encrypter: options.encrypter, plaintext })
      const signed = await options.signer.signToken({
        embedLongForm: true,
        payload: { jwe },
        header: options.header,
        yield: options.yield,
      })
      return stringifyToken(signed)
    }
  }
}

export type UnwrapEnvelopeParams = { message: string } & UnwrapOptions

export async function unwrapEnvelope({
  message,
  ...options
}: UnwrapEnvelopeParams): Promise<UnwrappedEnvelope> {
  const crypto = options.crypto
  const verifiers = { ...options.verifiers }
  const parts = message.split('.')
  if (parts.length === 5) {
    if (options.decrypter == null) throw new Error('Decrypter required for JWE message')
    const decrypted = await decryptToken({ decrypter: options.decrypter, jwe: message })
    const jwsString = new TextDecoder().decode(decrypted)
    const token = await verifyToken({
      keyPurpose: 'write',
      token: jwsString,
      crypto,
      verifiers,
      yield: options.yield,
    })
    return { payload: token.payload as Record<string, unknown>, mode: 'jws-in-jwe' }
  }
  if (parts.length === 3) {
    const token = await verifyToken({
      keyPurpose: 'write',
      token: message,
      crypto,
      verifiers,
      allowUnsigned: true,
      yield: options.yield,
    })
    if (isUnsignedToken(token)) {
      return { payload: token.payload as Record<string, unknown>, mode: 'plain' }
    }
    if ('jwe' in token.payload && typeof token.payload.jwe === 'string') {
      if (options.decrypter == null) throw new Error('Decrypter required for jwe-in-jws message')
      const decrypted = await decryptToken({
        decrypter: options.decrypter,
        jwe: token.payload.jwe,
      })
      const innerPayload = decodeRecord(() => parse(toUTF(decrypted)), 'Invalid envelope payload')
      return { payload: innerPayload, mode: 'jwe-in-jws' }
    }
    return { payload: token.payload as Record<string, unknown>, mode: 'jws' }
  }
  throw new Error(
    `Invalid envelope format: expected 3 or 5 dot-separated parts, got ${parts.length}`,
  )
}
