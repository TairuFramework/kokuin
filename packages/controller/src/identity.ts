import { compositePublicKey } from '@kokuin/crypto'
import type { CryptoOptions, SigningIdentitySignTokenParams } from '@kokuin/token'
import {
  createSigningIdentityForDID,
  type DIDString,
  encodePublicKey,
  type KEMIdentity,
  KEMKeyNotHeldError,
  type KeySigningIdentity,
} from '@kokuin/token'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'

import {
  agreementPath,
  authorityPath,
  type DerivedKeyPair,
  DerivedKeys,
  deriveKeyPair,
} from './derivation.js'
import { ControllerErrors } from './error-registry.js'
import { didFromInception, type InceptionEvent, keyTarget, type SignedEvent } from './events.js'
import type { KeyState } from './fold.js'
import { type ControllerLog, isControllerLog, MALFORMED_LOG } from './log.js'
import { CONTROLLER_AGREEMENT_ALGORITHM, CONTROLLER_SIGNING_ALGORITHM } from './policy.js'
import { currentState } from './state.js'

export type ControllerIdentity = KeySigningIdentity & KEMIdentity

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

function withKid(identity: KeySigningIdentity, kid: string): KeySigningIdentity {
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
} & CryptoOptions): KeySigningIdentity {
  if (state.keys.length === 0) {
    throw new Error(`Controller ${did} has no signing key`)
  }

  const key = encodePublicKey({ publicKey, alg: CONTROLLER_SIGNING_ALGORITHM })
  if (!state.keys.includes(key)) {
    throw ControllerErrors.create('CONTROLLER_KEY_MISMATCH', {
      message: `${CONTEXT}: ${mismatch} of ${did}`,
    })
  }

  return withKid(
    createSigningIdentityForDID({
      id: did,
      alg: CONTROLLER_SIGNING_ALGORITHM,
      publicKey,
      privateKey,
      crypto,
    }),
    keyTarget(key),
  )
}

export type IdentityForStateParams = CryptoOptions & {
  seed: Uint8Array
  profile: number
  did: DIDString
  state: KeyState
  keys: DerivedKeys
  suppliedKeys?: { authority: DerivedKeyPair; agreement?: DerivedKeyPair }
}

export function identityForState({
  keys,
  suppliedKeys,
  seed,
  profile,
  did,
  state,
  crypto,
}: IdentityForStateParams): ControllerIdentity {
  const authority =
    suppliedKeys?.authority ??
    keys.derive({
      seed,
      path: authorityPath({ profile, gen: state.keyGen, seq: state.keySeq }),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
  const signing = identityForKey({
    privateKey: authority.privateKey,
    publicKey: authority.publicKey,
    did,
    state,
    crypto,
    mismatch: 'derived key is not one of the current authority keys',
  })
  const agreement =
    suppliedKeys?.agreement ??
    keys.derive({
      seed,
      path: agreementPath({ profile, gen: state.keyGen, seq: state.keySeq }),
      alg: CONTROLLER_AGREEMENT_ALGORITHM,
    })
  const encoded = encodePublicKey({
    publicKey: agreement.publicKey,
    alg: CONTROLLER_AGREEMENT_ALGORITHM,
  })
  if (!state.agreement.includes(encoded)) {
    throw ControllerErrors.create('CONTROLLER_KEY_MISMATCH', {
      message: `${CONTEXT}: derived agreement key is not one of the current agreement keys of ${did}`,
    })
  }
  keys.wipe(authority.privateKey)
  return {
    ...signing,
    async decapsulate({ enc, key }) {
      const record = state.agreementHistory.find((record) => record.key === key)
      if (record === undefined) {
        throw new KEMKeyNotHeldError({
          message: `${CONTEXT}: agreement key was not published by ${did}: ${key}`,
        })
      }
      const pair = deriveKeyPair({
        seed,
        path: agreementPath({ profile, gen: record.keyGen, seq: record.keySeq }),
        alg: CONTROLLER_AGREEMENT_ALGORITHM,
      })
      try {
        const derived =
          crypto?.xwingDeriveKeyPair === undefined
            ? xwing.keygen(pair.privateKey)
            : await crypto.xwingDeriveKeyPair({ seed: pair.privateKey })
        try {
          if (
            encodePublicKey({
              alg: CONTROLLER_AGREEMENT_ALGORITHM,
              publicKey: derived.publicKey,
            }) !== key
          ) {
            throw ControllerErrors.create('CONTROLLER_KEY_MISMATCH', {
              message: `${CONTEXT}: derived agreement key does not match published key of ${did}`,
            })
          }
          return crypto?.xwingDecapsulate === undefined
            ? xwing.decapsulate(enc, derived.secretKey)
            : await crypto.xwingDecapsulate({ enc, secretKey: derived.secretKey })
        } finally {
          derived.secretKey.fill(0)
        }
      } finally {
        pair.privateKey.fill(0)
      }
    },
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
}: CreateControllerIdentityParams): Promise<ControllerIdentity> {
  seed = new Uint8Array(seed)
  const keys = new DerivedKeys()
  try {
    const did = didFromLog(log)
    return identityForState({
      keys,
      seed,
      profile,
      did,
      crypto,
      state: await currentState({ did, log, context: CONTEXT, crypto }),
    })
  } catch (error) {
    keys.wipe()
    seed.fill(0)
    throw error
  }
}

export type WithControllerIdentityParams<TResult> = CreateControllerIdentityParams & {
  use: (identity: ControllerIdentity) => Promise<TResult>
}

export async function withControllerIdentity<TResult>({
  seed: input,
  profile,
  log,
  crypto,
  use,
}: WithControllerIdentityParams<TResult>): Promise<TResult> {
  const seed = new Uint8Array(input)
  const keys = new DerivedKeys()
  const pending = new Set<Promise<unknown>>()
  let ended = false

  function track<TValue>(start: () => Promise<TValue>): Promise<TValue> {
    if (ended) {
      return Promise.reject(
        ControllerErrors.create('CONTROLLER_IDENTITY_ENDED', {
          message: 'Controller identity has ended',
        }),
      )
    }
    const work = start()
    pending.add(work)
    return work.finally(() => pending.delete(work))
  }

  try {
    const did = didFromLog(log)
    const state = await currentState({ did, log, context: CONTEXT, crypto })
    const identity = identityForState({ seed, profile, did, state, crypto, keys })
    return await use({
      ...identity,
      signToken: (params) => track(() => identity.signToken(params)),
      decapsulate: (params) => track(() => identity.decapsulate(params)),
    })
  } finally {
    ended = true
    await Promise.allSettled(pending)
    keys.wipe()
    seed.fill(0)
  }
}

export type CreateControllerIdentityWithKeyParams = CryptoOptions & {
  privateKey: Uint8Array
  log: ControllerLog
}

export async function createControllerIdentityWithKey({
  privateKey,
  log,
  crypto,
}: CreateControllerIdentityWithKeyParams): Promise<KeySigningIdentity> {
  privateKey = new Uint8Array(privateKey)
  try {
    const did = didFromLog(log)
    return identityForKey({
      privateKey,
      publicKey: compositePublicKey(privateKey),
      did,
      state: await currentState({ did, log, context: CONTEXT, crypto }),
      crypto,
      mismatch: 'the supplied key is not one of the current authority keys',
    })
  } catch (error) {
    privateKey.fill(0)
    throw error
  }
}
