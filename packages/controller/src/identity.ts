import type { CryptoOptions, SigningIdentitySignTokenParams } from '@kokuin/token'
import {
  createKeyAgreementIdentityForDID,
  createSigningIdentityForDID,
  type DIDString,
  type FullIdentity,
  type SigningIdentity,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'

import { agreementPath, authorityPath, deriveKeyPair } from './derivation.js'
import { didFromInception, type InceptionEvent, type SignedEvent } from './events.js'
import type { KeyState } from './fold.js'
import { encodeKey } from './keys.js'
import { type ControllerLog, isControllerLog, MALFORMED_LOG } from './log.js'
import { currentState } from './state.js'

const CONTEXT = 'Controller identity'

function didFromLog(log: ControllerLog): DIDString {
  if (!isControllerLog(log)) {
    throw new Error(`${CONTEXT}: ${MALFORMED_LOG}`)
  }
  if (log.chain.length === 0) {
    throw new Error(`${CONTEXT}: empty log`)
  }
  const first = log.chain[0] as SignedEvent<InceptionEvent>
  if (first.event.t !== 'icp') {
    throw new Error(`${CONTEXT}: first event must be an inception`)
  }
  return didFromInception(first.event)
}

function withKid(identity: SigningIdentity, kid: string): SigningIdentity {
  return {
    ...identity,
    async signToken<Payload extends Record<string, unknown> = Record<string, unknown>>({
      payload,
      ...options
    }: SigningIdentitySignTokenParams<Payload>) {
      for (const supplied of [options.kid, options.header?.kid]) {
        if (supplied != null && supplied !== kid) {
          throw new Error(
            `${CONTEXT}: cannot sign under kid ${String(supplied)}, this identity holds ${kid}`,
          )
        }
      }
      return await identity.signToken({
        ...options,
        payload,
        header: { ...options.header, kid },
      })
    },
  }
}

function identityForKey({
  privateKey,
  publicKey,
  did,
  state,
  mismatch,
  crypto,
}: {
  privateKey: Uint8Array
  publicKey: Uint8Array
  did: DIDString
  state: KeyState
  mismatch: string
} & CryptoOptions): SigningIdentity {
  if (state.keys.length === 0) {
    throw new Error(`Controller ${did} has no signing key`)
  }

  const key = encodeKey({ publicKey, alg: 'EdDSA' })
  if (!state.keys.includes(key)) {
    throw new Error(`${CONTEXT}: ${mismatch} of ${did}`)
  }

  return withKid(createSigningIdentityForDID({ id: did, privateKey, crypto }), `#${key}`)
}

function identityForState({
  seed,
  profile,
  did,
  state,
  crypto,
}: {
  seed: Uint8Array
  profile: number
  did: DIDString
  state: KeyState
} & CryptoOptions): FullIdentity {
  const authority = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: state.keyGen, seq: state.keySeq }),
    alg: 'EdDSA',
  })
  const signing = identityForKey({
    privateKey: authority.privateKey,
    publicKey: authority.publicKey,
    did,
    state,
    crypto,
    mismatch: 'derived key is not one of the current authority keys',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen: state.keyGen, seq: state.keySeq }),
    alg: 'X25519',
  })
  const encoded = encodeKey({ publicKey: agreement.publicKey, alg: 'X25519' })
  if (!state.agreement.includes(encoded)) {
    throw new Error(
      `${CONTEXT}: derived agreement key is not one of the current agreement keys of ${did}`,
    )
  }
  return {
    ...signing,
    ...createKeyAgreementIdentityForDID({ id: did, x25519PrivateKey: agreement.privateKey }),
  }
}

export type CreateControllerIdentityParams = CryptoOptions & {
  seed: Uint8Array
  profile: number
  log: ControllerLog
}

export async function createControllerIdentity({
  seed,
  profile,
  log,
  crypto,
}: CreateControllerIdentityParams): Promise<FullIdentity> {
  seed = seed.slice()
  const did = didFromLog(log)
  return identityForState({
    seed,
    profile,
    did,
    crypto,
    state: await currentState({ did, log, context: CONTEXT, crypto }),
  })
}

export type CreateControllerIdentityWithKeyParams = CryptoOptions & {
  privateKey: Uint8Array
  log: ControllerLog
}

export async function createControllerIdentityWithKey({
  privateKey,
  log,
  crypto,
}: CreateControllerIdentityWithKeyParams): Promise<SigningIdentity> {
  privateKey = privateKey.slice()
  const did = didFromLog(log)
  return identityForKey({
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
    did,
    state: await currentState({ did, log, context: CONTEXT, crypto }),
    crypto,
    mismatch: 'the supplied key is not one of the current authority keys',
  })
}
