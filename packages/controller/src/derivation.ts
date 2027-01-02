import { compositePublicKey } from '@kokuin/crypto'
import { ed25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'
import HDKey, { HARDENED_OFFSET } from 'micro-key-producer/slip10.js'

import { ControllerErrors } from './error-registry.js'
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
    throw ControllerErrors.create('INVALID_DERIVATION_INDEX', {
      message: `Derivation: ${name} must be a non-negative integer, got ${value}`,
    })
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
      throw ControllerErrors.create('INVALID_DERIVATION_INDEX', {
        message: 'Invalid agreementPath index',
      })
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
  let node = HDKey.fromMasterSeed(seed)
  try {
    const [root, ...parts] = path.split('/')
    if (!root || !/^[mM]'?$/.test(root)) {
      throw ControllerErrors.create('INVALID_DERIVATION_PATH', {
        message: 'Invalid derivation root',
      })
    }
    for (const part of parts) {
      const match = /^(\d+)('?)$/.exec(part)
      if (!match) {
        throw ControllerErrors.create('INVALID_DERIVATION_PATH', { message: 'Invalid child index' })
      }
      const index = Number(match[1])
      if (!Number.isSafeInteger(index) || index >= HARDENED_OFFSET) {
        throw ControllerErrors.create('INVALID_DERIVATION_INDEX', { message: 'Invalid index' })
      }
      const parent = node
      try {
        node = parent.deriveChild(index + (match[2] ? HARDENED_OFFSET : 0))
      } finally {
        wipeNode(parent)
      }
    }
    const info = new TextEncoder().encode(`${VERSION_TAG}|${alg}`)
    return hkdf(sha256, node.privateKey, undefined, info, length)
  } finally {
    wipeNode(node)
  }
}

function wipeNode(node: HDKey): void {
  node.privateKey.fill(0)
  node.chainCode.fill(0)
}

export type DeriveKeyPairParams = { seed: Uint8Array; path: string; alg: string }

export type DerivedKeyPair = { privateKey: Uint8Array; publicKey: Uint8Array }

export function deriveKeyPair({ alg, path, seed }: DeriveKeyPairParams): DerivedKeyPair {
  const privateKey = deriveKeyMaterial({ seed, path, alg })
  try {
    if (alg === 'ML-DSA-65-Ed25519') {
      return { privateKey, publicKey: compositePublicKey(privateKey) }
    }
    if (alg === 'EdDSA') {
      return { privateKey, publicKey: ed25519.getPublicKey(privateKey) }
    }
    if (alg === 'X-Wing') {
      const { publicKey, secretKey } = xwing.keygen(privateKey)
      secretKey.fill(0)
      return { privateKey, publicKey }
    }
    throw ControllerErrors.create('UNSUPPORTED_DERIVATION_ALGORITHM', {
      message: `Derivation: Unsupported algorithm for key pair derivation: ${alg}`,
    })
  } catch (error) {
    privateKey.fill(0)
    throw error
  }
}

export class DerivedKeys {
  #keys: Array<Uint8Array> = []

  derive(params: DeriveKeyPairParams): DerivedKeyPair {
    const pair = deriveKeyPair(params)
    this.#keys.push(pair.privateKey)
    return pair
  }

  wipe(keep?: Uint8Array): void {
    for (const key of this.#keys) {
      if (key !== keep) key.fill(0)
    }
  }
}
