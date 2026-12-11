import { compositePublicKey } from '@kokuin/crypto'
import { ed25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import HDKey from 'micro-key-producer/slip10.js'

import { VERSION_TAG } from './version.js'

export type DeriveKeyMaterialParams = {
  seed: Uint8Array
  path: string
  alg: string
  length?: number
}

const BASE_PATH = "m/44'/876'"
const DELEGABLE = "0'"
const ROOT_ONLY = "1'"
const ROLE_AUTHORITY = "0'"
const ROLE_AGREEMENT = "1'"

function assertIndex(name: string, value: number): void {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`Derivation: ${name} must be a non-negative integer, got ${value}`)
  }
}

function profilePath(profile: number): string {
  assertIndex('profile', profile)
  return `${BASE_PATH}/${DELEGABLE}/${profile}'`
}

export type AuthorityPathParams = { profile: number; gen: number; seq: number }

export function authorityPath({ seq, gen, profile }: AuthorityPathParams): string {
  assertIndex('gen', gen)
  assertIndex('seq', seq)
  return `${profilePath(profile)}/${ROLE_AUTHORITY}/${gen}'/${seq}'`
}

export type AgreementPathParams = { profile: number; gen: number; seq: number }

export type AgreementSeedSource = {
  exportAgreementSeed(params: AgreementPathParams): Promise<Uint8Array>
}

export function assertAgreementIndexes(params: AgreementPathParams): void {
  for (const value of [params.profile, params.gen, params.seq]) {
    if (!Number.isInteger(value) || value < 0 || value >= 0x80000000) {
      throw new Error('Invalid agreementPath index')
    }
  }
}

export function agreementPath({ seq, gen, profile }: AgreementPathParams): string {
  assertIndex('gen', gen)
  assertIndex('seq', seq)
  return `${profilePath(profile)}/${ROLE_AGREEMENT}/${gen}'/${seq}'`
}

export function recoveryPath(profile: number): string {
  assertIndex('profile', profile)
  return `${BASE_PATH}/${ROOT_ONLY}/${profile}'`
}

const KEY_LENGTHS: Record<string, number> = {
  EdDSA: 32,
  'ML-DSA-65-Ed25519': 64,
  'X-Wing': 32,
  'ML-DSA-65': 32,
  'ML-KEM-768': 64,
}

export function deriveKeyMaterial({
  seed,
  path,
  alg,
  length = KEY_LENGTHS[alg] ?? 32,
}: DeriveKeyMaterialParams): Uint8Array {
  const node = HDKey.fromMasterSeed(seed).derive(path)
  const ikm = node.privateKey
  if (ikm == null) {
    throw new Error(`Derivation: no private key at path ${path}`)
  }
  const info = new TextEncoder().encode(`${VERSION_TAG}|${alg}`)
  return hkdf(sha256, ikm, undefined, info, length)
}

export type DeriveKeyPairParams = { seed: Uint8Array; path: string; alg: string }

export type DerivedKeyPair = { privateKey: Uint8Array; publicKey: Uint8Array }

export function deriveKeyPair({ alg, path, seed }: DeriveKeyPairParams): DerivedKeyPair {
  const privateKey = deriveKeyMaterial({ seed, path, alg })
  if (alg === 'ML-DSA-65-Ed25519') {
    return { privateKey, publicKey: compositePublicKey(privateKey) }
  }
  if (alg === 'EdDSA') {
    return { privateKey, publicKey: ed25519.getPublicKey(privateKey) }
  }
  if (alg === 'X-Wing') {
    return { privateKey, publicKey: xwing.keygen(privateKey).publicKey }
  }
  throw new Error(`Derivation: Unsupported algorithm for key pair derivation: ${alg}`)
}
