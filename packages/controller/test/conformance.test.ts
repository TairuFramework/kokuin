import type {
  ConformanceEpochBody,
  ConformanceEpochSigner,
  ConformanceSuite,
  ControllerImplementation,
} from '@kokuin/controller-conformance'
import { runControllerConformance } from '@kokuin/controller-conformance'
import { encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  createAdd,
  createRemove,
  createRenew,
  createRevoke,
  type EpochSigner,
} from '../src/epoch-events.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type EventCommon,
  type StateSnapshot,
  signEvent,
} from '../src/events.js'
import { foldLog, type KeyState } from '../src/fold.js'
import { enumerateProfiles } from '../src/profiles.js'
import { resolveBranches } from '../src/supersede.js'
import { memberAuthorityPrivateKey, memberDID } from './member-fixture.js'

type AuthorityPrivateKeyParams = { seed: Uint8Array; profile: number; gen: number; seq: number }
type SignEventParams = { event: EventCommon; privateKeys: Array<Uint8Array> }
type CreateRotateParams = {
  seed: Uint8Array
  profile: number
  did: string
  state?: KeyState
  prior: EventCommon
  snapshot: StateSnapshot
}

function recoveryPrivateKey({ seed, profile }: { seed: Uint8Array; profile: number }): Uint8Array {
  return deriveKeyPair({ seed, path: recoveryPath(profile), alg: 'ML-DSA-65-Ed25519' }).privateKey
}

function authorityPrivateKey({ seed, profile, gen, seq }: AuthorityPrivateKeyParams): Uint8Array {
  return deriveKeyPair({
    seed,
    path: authorityPath({ profile, gen, seq }),
    alg: 'ML-DSA-65-Ed25519',
  }).privateKey
}

function memberKeyPair(): { privateKey: Uint8Array; key: string; did: string } {
  const privateKey = ed25519.utils.randomSecretKey()
  const key = encodePublicKey({ publicKey: ed25519.getPublicKey(privateKey), alg: 'EdDSA' })
  return { privateKey: memberAuthorityPrivateKey(key), key, did: memberDID(key) }
}

async function createEpochEvent({
  signer: conformanceSigner,
  did,
  head,
  parents,
  body,
}: {
  signer: ConformanceEpochSigner
  did: string
  head: KeyState
  parents: Array<string>
  body: ConformanceEpochBody
}) {
  const signer: EpochSigner =
    'root' in conformanceSigner
      ? conformanceSigner
      : {
          member: {
            authorityPrivateKey: conformanceSigner.member.privateKey,
            add: conformanceSigner.member.add,
          },
        }
  const base = { did, head, parents }
  switch (body.t) {
    case 'add':
      if (!('root' in signer)) {
        throw new Error('an add is root-only')
      }
      return await createAdd({ ...base, ...signer.root, member: body.member })
    case 'ren':
      return await createRenew({ ...base, signer, add: body.add, lease: body.lease })
    case 'rmv':
      return await createRemove({ ...base, signer, add: body.add })
    case 'rev':
      return await createRevoke({ ...base, signer, target: body.target })
  }
}

const suite: ConformanceSuite = {
  describe,
  expect,
  test,
}

const implementation = {
  name: '@kokuin/controller',
  createInception,
  createRotate: async ({ seed, profile, did, prior, state, snapshot }: CreateRotateParams) => {
    return await createRotate({ seed, profile, did, prior, state, snapshot })
  },
  createReset,
  didFromInception,
  foldLog,
  resolveBranches,
  enumerateProfiles,
  digestOf,
  recoveryPrivateKey,
  authorityPrivateKey,
  createEpochEvent,
  memberKeyPair,
  memberPeerDID: memberDID,
  signEvent: async ({ event, privateKeys }: SignEventParams) => {
    return await signEvent(
      event,
      privateKeys.map((privateKey) => ({
        alg: privateKey.length === 64 ? 'ML-DSA-65-Ed25519' : 'EdDSA',
        privateKey,
      })),
    )
  },
}

runControllerConformance({
  suite,
  impl: implementation as unknown as ControllerImplementation,
})
