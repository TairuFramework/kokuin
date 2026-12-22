import type { SigningIdentitySignTokenParams } from '@kokuin/token'
import {
  CODECS,
  getDID,
  type KeySigningIdentity,
  type SignedHeader,
  type SignedToken,
  TokenErrors,
} from '@kokuin/token'
import { p256 } from '@noble/curves/nist.js'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'

import { type BrowserKeyRecord, getES256PublicKey, type LegacyES256Record } from './utils.js'

export async function createBrowserIdentity(record: BrowserKeyRecord): Promise<KeySigningIdentity> {
  const alg = 'EdDSA'
  const publicKey = record.publicKey
  const id = getDID({ codec: CODECS.EdDSA, publicKey })

  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    if (payload.iss != null && payload.iss !== id) {
      throw TokenErrors.create('INVALID_PAYLOAD', {
        message: 'Invalid payload: issuer does not match signer',
      })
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

  return { id, alg, publicKey, signToken }
}

const P256_N = p256.Point.Fn.ORDER

function normalizeSignatureToLowS(sig: Uint8Array): Uint8Array {
  const parsed = p256.Signature.fromBytes(sig, 'compact')
  if (!parsed.hasHighS()) return sig
  return new p256.Signature(parsed.r, P256_N - parsed.s).toBytes('compact')
}

export async function createLegacyES256Identity(
  record: LegacyES256Record,
): Promise<KeySigningIdentity> {
  const alg = 'ES256'
  const publicKey = await getES256PublicKey(record)
  const id = getDID({ codec: CODECS.ES256, publicKey })

  async function signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
    payload,
    ...options
  }: SigningIdentitySignTokenParams<Payload>): Promise<SignedToken<Payload>> {
    if (payload.iss != null && payload.iss !== id) {
      throw TokenErrors.create('INVALID_PAYLOAD', {
        message: 'Invalid payload: issuer does not match signer',
      })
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
