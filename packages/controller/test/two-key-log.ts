import type { DIDString } from '@kokuin/token'
import { encodePublicKey } from '@kokuin/token'

import { digestOf } from '../src/canonical.js'
import { agreementPath, authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  didFromInception,
  type InceptionEvent,
  type SignedEvent,
  signEvent,
} from '../src/events.js'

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
    alg: 'ML-DSA-65-Ed25519',
  })
  const controllerNext = deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const cosigner = deriveKeyPair({
    seed: COSIGNER_SEED,
    path: authorityPath({ profile, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const cosignerNext = deriveKeyPair({
    seed: COSIGNER_SEED,
    path: authorityPath({ profile, gen: 0, seq: 1 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const agreement = deriveKeyPair({
    seed,
    path: agreementPath({ profile, gen: 0, seq: 0 }),
    alg: 'X-Wing',
  })
  const recovery = deriveKeyPair({ seed, path: recoveryPath(profile), alg: 'ML-DSA-65-Ed25519' })

  const cosignerKey = encodePublicKey({ publicKey: cosigner.publicKey, alg: 'ML-DSA-65-Ed25519' })
  const controllerKey = encodePublicKey({
    publicKey: controller.publicKey,
    alg: 'ML-DSA-65-Ed25519',
  })
  const event: InceptionEvent = {
    v: 1,
    t: 'icp',
    g: 0,
    s: 0,
    crit: true,
    k: [cosignerKey, controllerKey],
    ka: [encodePublicKey({ publicKey: agreement.publicKey, alg: 'X-Wing' })],
    n: [
      digestOf(encodePublicKey({ publicKey: cosignerNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
      digestOf(encodePublicKey({ publicKey: controllerNext.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    ],
    kt: 2,
    nt: 2,
    r: digestOf(encodePublicKey({ publicKey: recovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
  }
  const inception: SignedEvent<InceptionEvent> = {
    event,
    sigs: await signEvent(
      event,
      [cosigner.privateKey, controller.privateKey].map((privateKey) => ({
        alg: 'ML-DSA-65-Ed25519',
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
  return encodePublicKey({
    publicKey: deriveKeyPair({
      seed: new Uint8Array(32).fill(31),
      path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
      alg: 'ML-DSA-65-Ed25519',
    }).publicKey,
    alg: 'ML-DSA-65-Ed25519',
  })
}
