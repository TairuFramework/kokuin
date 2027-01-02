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
    throw new Error(`${CONTEXT}: ${mismatch} of ${did}`)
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
  keys?: { authority: DerivedKeyPair; agreement?: DerivedKeyPair }
}

export function identityForState({
  keys: suppliedKeys,
  seed,
  profile,
  did,
  state,
  crypto,
}: IdentityForStateParams): ControllerIdentity {
  const authority =
    suppliedKeys?.authority ??
    deriveKeyPair({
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
    deriveKeyPair({
      seed,
      path: agreementPath({ profile, gen: state.keyGen, seq: state.keySeq }),
      alg: CONTROLLER_AGREEMENT_ALGORITHM,
    })
  const encoded = encodePublicKey({
    publicKey: agreement.publicKey,
    alg: CONTROLLER_AGREEMENT_ALGORITHM,
  })
  if (!state.agreement.includes(encoded)) {
    throw new Error(
      `${CONTEXT}: derived agreement key is not one of the current agreement keys of ${did}`,
    )
  }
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
            throw new Error(
              `${CONTEXT}: derived agreement key does not match published key of ${did}`,
            )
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
  const did = didFromLog(log)
  return identityForState({
    seed,
    profile,
    did,
    crypto,
    state: await currentState({ did, log, context: CONTEXT, crypto }),
  })
}

export type WithControllerIdentityParams<T> = CreateControllerIdentityParams & {
  use: (identity: ControllerIdentity) => Promise<T>
}

export async function withControllerIdentity<T>({
  seed: input,
  profile,
  log,
  crypto,
  use,
}: WithControllerIdentityParams<T>): Promise<T> {
  const seed = new Uint8Array(input)
  const keys = new DerivedKeys()
  const pending = new Set<Promise<unknown>>()
  let ended = false

  function track<Value>(start: () => Promise<Value>): Promise<Value> {
    if (ended) return Promise.reject(new Error('Controller identity has ended'))
    const work = start()
    pending.add(work)
    const remove = () => pending.delete(work)
    work.then(remove, remove)
    return work
  }

  try {
    const did = didFromLog(log)
    const state = await currentState({ did, log, context: CONTEXT, crypto })
    const position = { profile, gen: state.keyGen, seq: state.keySeq }
    const authority = keys.derive({
      seed,
      path: authorityPath(position),
      alg: CONTROLLER_SIGNING_ALGORITHM,
    })
    const agreement = keys.derive({
      seed,
      path: agreementPath(position),
      alg: CONTROLLER_AGREEMENT_ALGORITHM,
    })
    const identity = identityForState({
      seed,
      profile,
      did,
      state,
      crypto,
      keys: { authority, agreement },
    })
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
  const did = didFromLog(log)
  return identityForKey({
    privateKey,
    publicKey: compositePublicKey(privateKey),
    did,
    state: await currentState({ did, log, context: CONTEXT, crypto }),
    crypto,
    mismatch: 'the supplied key is not one of the current authority keys',
  })
}
