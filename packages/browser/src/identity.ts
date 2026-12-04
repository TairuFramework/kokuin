import type {
  KeyAgreementIdentityAgreeKeyParams,
  SigningIdentitySignTokenParams,
} from '@kokuin/token'
import {
  CODECS,
  type FullIdentity,
  getDID,
  type SignedHeader,
  type SignedToken,
  type SigningIdentity,
} from '@kokuin/token'
import { x25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'

import { type BrowserKeyRecord, getES256PublicKey, type LegacyES256Record } from './utils.js'

export async function createBrowserIdentity(record: BrowserKeyRecord): Promise<FullIdentity> {
  const alg = 'EdDSA'
  const publicKey = record.publicKey
  const id = getDID({ codec: CODECS.EdDSA, publicKey })

  const agreementPublic = x25519.getPublicKey(record.agreementSecret)
  const agreement = await globalThis.crypto.subtle.importKey(
    'jwk',
    {
      kty: 'OKP',
      crv: 'X25519',
      d: toB64U(record.agreementSecret),
      x: toB64U(agreementPublic),
    },
    { name: 'X25519' },
    false,
    ['deriveBits'],
  )

  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    if (payload.iss != null && payload.iss !== id) {
      throw new Error('Invalid payload: issuer does not match signer')
    }

    const fullHeader = {
      ...(options.header ?? {}),
      typ: 'JWT',
      alg,
    } as SignedHeader
    const fullPayload = { ...payload, iss: id }
    const data = `${b64uFromJSON(fullHeader)}.${b64uFromJSON(fullPayload)}`

    const signature = await globalThis.crypto.subtle.sign(
      { name: 'Ed25519' },
      record.signing,
      fromUTF(data) as BufferSource,
    )

    return {
      header: fullHeader,
      payload: fullPayload,
      signature: toB64U(new Uint8Array(signature)),
      data,
    }
  }

  async function agreeKey({
    ephemeralPublicKey,
  }: KeyAgreementIdentityAgreeKeyParams): Promise<Uint8Array> {
    const ephemeral = await globalThis.crypto.subtle.importKey(
      'raw',
      ephemeralPublicKey as BufferSource,
      { name: 'X25519' },
      true,
      [],
    )
    const shared = await globalThis.crypto.subtle.deriveBits(
      { name: 'X25519', public: ephemeral },
      agreement,
      256,
    )
    return new Uint8Array(shared)
  }

  return { id, alg, publicKey, signToken, agreeKey }
}

const P256_N = p256.Point.Fn.ORDER

function normalizeSignatureToLowS(sig: Uint8Array): Uint8Array {
  const parsed = p256.Signature.fromBytes(sig, 'compact')
  if (!parsed.hasHighS()) return sig
  return new p256.Signature(parsed.r, P256_N - parsed.s).toBytes('compact')
}

export async function createLegacyES256Identity(
  record: LegacyES256Record,
): Promise<SigningIdentity> {
  const alg = 'ES256'
  const publicKey = await getES256PublicKey(record)
  const id = getDID({ codec: CODECS.ES256, publicKey })

  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    if (payload.iss != null && payload.iss !== id) {
      throw new Error('Invalid payload: issuer does not match signer')
    }

    const fullHeader = {
      ...(options.header ?? {}),
      typ: 'JWT',
      alg,
    } as SignedHeader
    const fullPayload = { ...payload, iss: id }
    const data = `${b64uFromJSON(fullHeader)}.${b64uFromJSON(fullPayload)}`

    const signature = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      record.privateKey,
      fromUTF(data) as BufferSource,
    )

    return {
      header: fullHeader,
      payload: fullPayload,
      signature: toB64U(normalizeSignatureToLowS(new Uint8Array(signature))),
      data,
    }
  }

  return { id, alg, publicKey, signToken }
}
