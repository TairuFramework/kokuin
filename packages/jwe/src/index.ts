import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import {
  type AgreementAlgorithm,
  type AgreementKey,
  createUnsignedToken,
  type DIDMethodResolver,
  decodePeer4,
  findMethodResolver,
  getAgreementKey,
  getPeer4ShortForm,
  getSignatureInfo,
  isKEMIdentity,
  isPeer4,
  isUnsignedToken,
  type KEMIdentity,
  type KeyAgreementIdentity,
  type MethodRegistry,
  type ResolvedAgreementKey,
  type SigningIdentity,
  stringifyToken,
  type Verifiers,
  verifyToken,
  type YieldOptions,
} from '@kokuin/token'
import { gcm } from '@noble/ciphers/aes.js'
import { randomBytes } from '@noble/ciphers/utils.js'
import { ed25519, x25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@sozai/bytes'
import { fromB64U, toB64U } from '@sozai/codec'
import { b64uFromJSON, b64uToJSON } from '@sozai/json'

import { hpkeOpen, hpkeSeal } from './hpke.js'

const HPKE_ALG = 'HPKE-XWING-SHA512-A256GCM-KE'

export type HPKEJWEHeader = { alg: string; enc: string; ek: string; kid: string }

export type ConcatKDFParams = {
  sharedSecret: Uint8Array
  keyLength: number
  algorithmID: string
  partyUInfo: Uint8Array
  partyVInfo: Uint8Array
}

export type JWEHeader = {
  alg: string
  enc: string
  epk: { kty: string; crv: string; x: string }
  apu?: string
  apv?: string
}

export type TokenEncrypter = {
  recipientID?: string
  encrypt(plaintext: Uint8Array): Promise<string>
}

export type EncryptOptions = {
  algorithm: 'X25519'
}

export type SharedSecretResult = {
  sharedSecret: Uint8Array
  ephemeralPublicKey: Uint8Array
}

function uint32BE(value: number): Uint8Array {
  const buf = new Uint8Array(4)
  const view = new DataView(buf.buffer)
  view.setUint32(0, value, false)
  return buf
}

function lengthPrefixed(data: Uint8Array): Uint8Array {
  const prefix = uint32BE(data.length)
  return concatBytes([prefix, data])
}

export function concatKDF(params: ConcatKDFParams): Uint8Array {
  const { sharedSecret, keyLength, algorithmID, partyUInfo, partyVInfo } = params
  const encoder = new TextEncoder()

  const algID = lengthPrefixed(encoder.encode(algorithmID))
  const apu = lengthPrefixed(partyUInfo)
  const apv = lengthPrefixed(partyVInfo)
  const keyDataLen = uint32BE(keyLength)

  const round = uint32BE(1)

  const parts = [round, sharedSecret, algID, apu, apv, keyDataLen]
  return sha256(concatBytes(parts)).slice(0, keyLength / 8)
}

function agreeWithKey(recipientPublicKey: Uint8Array): SharedSecretResult {
  const ephemeralPrivateKey = x25519.utils.randomSecretKey()
  return {
    ephemeralPublicKey: x25519.getPublicKey(ephemeralPrivateKey),
    sharedSecret: x25519.getSharedSecret(ephemeralPrivateKey, recipientPublicKey),
  }
}

function encryptWithX25519(recipientPublicKey: Uint8Array, plaintext: Uint8Array): string {
  const { sharedSecret, ephemeralPublicKey } = agreeWithKey(recipientPublicKey)

  const cek = concatKDF({
    sharedSecret,
    keyLength: 256,
    algorithmID: 'A256GCM',
    partyUInfo: new Uint8Array(0),
    partyVInfo: new Uint8Array(0),
  })

  const iv = randomBytes(12)

  const protectedHeader: JWEHeader = {
    alg: 'ECDH-ES',
    enc: 'A256GCM',
    epk: {
      kty: 'OKP',
      crv: 'X25519',
      x: toB64U(ephemeralPublicKey),
    },
  }

  const encodedHeader = b64uFromJSON(protectedHeader as unknown as Record<string, unknown>)

  const aad = new TextEncoder().encode(encodedHeader)

  const cipher = gcm(cek, iv, aad)
  const ciphertextWithTag = cipher.encrypt(plaintext)

  const ciphertext = ciphertextWithTag.slice(0, ciphertextWithTag.length - 16)
  const tag = ciphertextWithTag.slice(ciphertextWithTag.length - 16)

  return [encodedHeader, '', toB64U(iv), toB64U(ciphertext), toB64U(tag)].join('.')
}

function resolveX25519Key(recipient: string): { key: Uint8Array; id: string }
function resolveX25519Key(recipient: Uint8Array): { key: Uint8Array; id?: undefined }
function resolveX25519Key(recipient: Uint8Array | string): { key: Uint8Array; id?: string } {
  if (typeof recipient !== 'string') {
    return { key: recipient }
  }

  if (isPeer4(recipient)) {
    const shortForm = getPeer4ShortForm(recipient)
    if (recipient === shortForm) {
      throw new Error(
        `Cannot encrypt to a did:peer:4 short form: ${shortForm}. Pass the long form, which carries the document.`,
      )
    }
    const { doc } = decodePeer4({ longForm: recipient })
    const key = getAgreementKey(doc)
    if (key == null || key.alg !== 'X25519') {
      throw new Error(`Recipient publishes no X25519 keyAgreement key: ${shortForm}`)
    }
    return { key: key.publicKey, id: shortForm }
  }

  const [algorithm, publicKey] = getSignatureInfo(recipient)
  if (algorithm === 'EdDSA') {
    return { key: ed25519.utils.toMontgomery(publicKey), id: recipient }
  }
  throw new Error(`Unsupported DID algorithm for encryption: ${algorithm}`)
}

export function deriveSharedSecret(recipient: string): SharedSecretResult {
  if (typeof recipient !== 'string') {
    throw new Error('deriveSharedSecret requires a DID string')
  }
  return agreeWithKey(resolveX25519Key(recipient).key)
}

export type EncapsulationResult = { sharedSecret: Uint8Array; enc: Uint8Array; key: string }
export type EncapsulateToParams = {
  recipient: string
  methods?: DIDMethodResolver
  crypto?: CryptoProvider
}

function resolveXWingPeer(recipient: string): AgreementKey {
  if (!isPeer4(recipient)) {
    throw new Error(
      `Cannot encrypt to ${recipient}: requires a long-form did:peer:4 X-Wing recipient`,
    )
  }
  if (recipient === getPeer4ShortForm(recipient)) {
    throw new Error(
      `Cannot encrypt to a did:peer:4 short form: ${recipient}. Pass the long form, which carries the document.`,
    )
  }
  const { doc } = decodePeer4({ longForm: recipient })
  const key = getAgreementKey(doc)
  if (key == null || key.alg !== 'X-Wing') {
    throw new Error(`Recipient publishes no X-Wing keyAgreement key: ${recipient}`)
  }
  return key
}

async function resolveXWingRecipient({
  recipient,
  methods,
}: EncapsulateToParams): Promise<AgreementKey> {
  if (!recipient.startsWith('did:kokuin:')) return resolveXWingPeer(recipient)
  if (methods?.method !== 'kokuin' || methods.resolveAgreementKey == null) {
    throw new Error(`Cannot encrypt to ${recipient}: no resolver supporting key agreement`)
  }
  const keys = await methods.resolveAgreementKey(recipient)
  const key = keys.find((entry) => entry.alg === 'X-Wing')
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

export type CreateTokenEncrypterParams =
  | ({ recipient: Uint8Array } & EncryptOptions)
  | { recipient: string; algorithm?: 'X25519' }

export function createTokenEncrypter({
  recipient,
  ...options
}: CreateTokenEncrypterParams): TokenEncrypter {
  if (typeof recipient !== 'string' && options.algorithm !== 'X25519') {
    throw new Error(`Unsupported algorithm: ${options.algorithm}`)
  }

  if (typeof recipient === 'string') {
    return createHPKEEncrypter({
      key: resolveXWingPeer(recipient),
      recipientID: getPeer4ShortForm(recipient),
    })
  }
  const { key, id } = resolveX25519Key(recipient)

  return {
    recipientID: id,
    async encrypt(plaintext: Uint8Array): Promise<string> {
      return encryptWithX25519(key, plaintext)
    },
  }
}

export type ResolveRecipientOptions = {
  methods: MethodRegistry
}

const AGREEMENT_PREFERENCE: Array<AgreementAlgorithm> = ['X25519']

async function resolveViaMethodResolver(
  recipient: string,
  resolver: DIDMethodResolver,
): Promise<{ key: Uint8Array; id: string }> {
  if (resolver.resolveAgreementKey == null) {
    throw new Error(`Cannot encrypt: ${resolver.method} does not support key agreement`)
  }
  const keys: Array<ResolvedAgreementKey> = await resolver.resolveAgreementKey(recipient)
  for (const alg of AGREEMENT_PREFERENCE) {
    const match = keys.find((key) => key.alg === alg)
    if (match != null) {
      return { key: match.publicKey, id: recipient }
    }
  }
  throw new Error(
    `Cannot encrypt to ${recipient}: no supported key agreement algorithm in [${keys
      .map((key) => key.alg)
      .join(', ')}]`,
  )
}

function isSelfContainedRecipient(recipient: string): boolean {
  return recipient.startsWith('did:peer:4z') || recipient.startsWith('did:key:')
}

async function resolveRecipientKey(
  recipient: string,
  options: ResolveRecipientOptions,
): Promise<{ key: Uint8Array; id: string }> {
  if (recipient.startsWith('did:peer:4z')) {
    return resolveX25519Key(recipient)
  }
  const resolver = findMethodResolver({ registry: options.methods, did: recipient })
  if (resolver != null) {
    return resolveViaMethodResolver(recipient, resolver)
  }
  if (isSelfContainedRecipient(recipient)) {
    return resolveX25519Key(recipient)
  }
  const method = recipient.split(':').slice(0, 2).join(':')
  throw new Error(`Cannot encrypt: no resolver registered for ${method}`)
}

export type DeriveSharedSecretAsyncParams = { recipient: string } & ResolveRecipientOptions

export async function deriveSharedSecretAsync({
  recipient,
  ...options
}: DeriveSharedSecretAsyncParams): Promise<SharedSecretResult> {
  if (typeof recipient !== 'string') {
    throw new Error('deriveSharedSecretAsync requires a DID string')
  }
  const { key } = await resolveRecipientKey(recipient, options)
  return agreeWithKey(key)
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
    recipientID: isPeer4(recipient) ? getPeer4ShortForm(recipient) : recipient,
    crypto,
  })
}

export type EncryptTokenParams = { encrypter: TokenEncrypter; plaintext: Uint8Array }

export async function encryptToken({ plaintext, encrypter }: EncryptTokenParams): Promise<string> {
  return encrypter.encrypt(plaintext)
}

export type DecryptTokenParams = { decrypter: KeyAgreementIdentity | KEMIdentity; jwe: string }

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

  const header = b64uToJSON<JWEHeader | HPKEJWEHeader>(encodedHeader)
  if (header.alg === HPKE_ALG) {
    if (header.enc !== 'A256GCM') throw new Error(`Unsupported JWE encryption: ${header.enc}`)
    if (
      !('kid' in header) ||
      typeof header.kid !== 'string' ||
      !header.kid ||
      typeof header.ek !== 'string'
    ) {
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

  if (header.alg !== 'ECDH-ES') {
    throw new Error(`Unsupported JWE algorithm: ${header.alg}`)
  }
  if (header.enc !== 'A256GCM') {
    throw new Error(`Unsupported JWE encryption: ${header.enc}`)
  }

  if (!('epk' in header) || !('agreeKey' in decrypter))
    throw new Error('Invalid ECDH-ES header or decrypter')
  const ephemeralPublicKey = fromB64U(header.epk.x)

  const sharedSecret = await decrypter.agreeKey({ ephemeralPublicKey })

  const cek = concatKDF({
    sharedSecret,
    keyLength: 256,
    algorithmID: 'A256GCM',
    partyUInfo: header.apu != null ? fromB64U(header.apu) : new Uint8Array(0),
    partyVInfo: header.apv != null ? fromB64U(header.apv) : new Uint8Array(0),
  })

  const iv = fromB64U(encodedIV)
  const ciphertext = fromB64U(encodedCiphertext)
  const tag = fromB64U(encodedTag)

  const ciphertextWithTag = concatBytes([ciphertext, tag])

  const aad = new TextEncoder().encode(encodedHeader)

  const cipher = gcm(cek, iv, aad)
  return cipher.decrypt(ciphertextWithTag)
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
  decrypter?: KeyAgreementIdentity | KEMIdentity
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
      const plaintext = new TextEncoder().encode(JSON.stringify(payload))
      const jwe = await encryptToken({ encrypter: options.encrypter, plaintext })
      const signed = await options.signer.signToken({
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
    const token = await verifyToken({ token: jwsString, crypto, verifiers, yield: options.yield })
    return { payload: token.payload as Record<string, unknown>, mode: 'jws-in-jwe' }
  }
  if (parts.length === 3) {
    const token = await verifyToken({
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
        jwe: token.payload.jwe as string,
      })
      const innerPayload = JSON.parse(new TextDecoder().decode(decrypted))
      return { payload: innerPayload, mode: 'jwe-in-jws' }
    }
    return { payload: token.payload as Record<string, unknown>, mode: 'jws' }
  }
  throw new Error(
    `Invalid envelope format: expected 3 or 5 dot-separated parts, got ${parts.length}`,
  )
}
