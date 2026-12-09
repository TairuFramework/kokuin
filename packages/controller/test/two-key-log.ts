import type { DIDString } from '@kokuin/token'

import { digestOf } from '../src/canonical.js'
import { agreementPath, authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  didFromInception,
  type InceptionEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'
import { encodeKey } from '../src/keys.js'

const COSIGNER_SEED = new Uint8Array(32).fill(23)

export type TwoKeyLog = {
  did: DIDString
  log: Array<SignedEvent>
  inception: SignedEvent<InceptionEvent>
  cosignerKey: string
  controllerKey: string
}

export async function buildTwoKeyLog(seed: Uint8Array, profile = 0): Promise<TwoKeyLog> {
  const controller = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 0 }),
    alg: 'EdDSA',
  })
  const controllerNext = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: 'EdDSA',
  })
  const cosigner = deriveKeyPair({
    seed: COSIGNER_SEED,
    path: authorityPath({ profile, gen: 0, seq: 0 }),
    alg: 'EdDSA',
  })
  const cosignerNext = deriveKeyPair({
    seed: COSIGNER_SEED,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: 'EdDSA',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })
  const recovery = deriveKeyPair({ seed, path: recoveryPath(profile), alg: 'EdDSA' })

  const cosignerKey = encodeKey({ publicKey: cosigner.publicKey, alg: 'EdDSA' })
  const controllerKey = encodeKey({ publicKey: controller.publicKey, alg: 'EdDSA' })
  const event: InceptionEvent = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [cosignerKey, controllerKey],
    ka: [encodeKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [
      digestOf(encodeKey({ publicKey: cosignerNext.publicKey, alg: 'EdDSA' })),
      digestOf(encodeKey({ publicKey: controllerNext.publicKey, alg: 'EdDSA' })),
    ],
    kt: 2,
    nt: 2,
    r: digestOf(encodeKey({ publicKey: recovery.publicKey, alg: 'EdDSA' })),
  }
  const inception: SignedEvent<InceptionEvent> = {
    event,
    sigs: await signEvent(
      event,
      [cosigner.privateKey, controller.privateKey].map((privateKey) => ({
        alg: 'EdDSA',
        privateKey,
      })),
    ),
  }

  return {
    did: didFromInception(event),
    log: [inception],
    inception,
    cosignerKey,
    controllerKey,
  }
}

export function strangerKey(): string {
  return encodeKey({
    publicKey: deriveKeyPair({
      seed: new Uint8Array(32).fill(31),
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'EdDSA',
    }).publicKey,
    alg: 'EdDSA',
  })
}
