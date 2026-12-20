import { encodePublicKey } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { digestOf } from '../src/canonical.js'
import { authorityPath, deriveKeyPair, recoveryPath } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  type RotateEvent,
  type SignedEvent,
  signEvent,
  verifyReset,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'

type ResignParams = { event: RotateEvent; seed: Uint8Array; keyGen: number; keySeq: number }

const ownerSeed = new Uint8Array(32).fill(1)
const newRootSeed = new Uint8Array(32).fill(77)

function recoveryKeyOf(seed: Uint8Array) {
  return deriveKeyPair({ seed, path: recoveryPath(0), alg: 'ML-DSA-65-Ed25519' })
}

async function resign({
  event,
  seed,
  keyGen,
  keySeq,
}: ResignParams): Promise<SignedEvent<RotateEvent>> {
  const key = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: keyGen, seq: keySeq }),
    alg: 'ML-DSA-65-Ed25519',
  })
  return {
    event,
    sigs: await signEvent(event, [{ alg: 'ML-DSA-65-Ed25519', privateKey: key.privateKey }]),
  }
}

type RotateWithRecovery = RotateEvent & { r: string }

describe('ATTACK: `RotateEvent.r` — the documented recovery-commitment update', () => {
  test('ROW 1 (closed): a rotate carrying `r` is refused, not accepted-and-ignored', async () => {
    const icp = await createInception({ seed: ownerSeed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot = await createRotate({
      seed: ownerSeed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })

    const newRecovery = recoveryKeyOf(newRootSeed)

    const mutated: RotateWithRecovery = {
      ...rot.event,
      r: digestOf(encodePublicKey({ publicKey: newRecovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    const folded = await foldLog({ did, input: { chain: [icp, forgedRot], events: [] } })
    expect(folded).toEqual({ ok: false, reason: 'malformed log', index: 0 })

    const control = await resign({ event: { ...rot.event }, seed: ownerSeed, keyGen: 0, keySeq: 1 })
    const controlFold = await foldLog({ did, input: { chain: [icp, control], events: [] } })
    expect(controlFold.ok).toBe(true)
    if (!controlFold.ok) return
    const controlState = controlFold.states[1]
    if (controlState === undefined) throw new Error('expected a rotated state')
    expect(controlState.recovery).toBe(icp.event.r)
  })

  test('ROW 2 (unchanged): a foreign recovery key cannot author a reset — now for one reason', async () => {
    const icp = await createInception({ seed: ownerSeed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot = await createRotate({
      seed: ownerSeed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const newRecovery = recoveryKeyOf(newRootSeed)
    const mutated: RotateWithRecovery = {
      ...rot.event,
      r: digestOf(encodePublicKey({ publicKey: newRecovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    const newRootReset = await createReset({ seed: newRootSeed, profile: 0, gen: 1 })
    const body: RotateEvent = { ...newRootReset.event, i: did, p: digestOf(icp.event) }
    const signedByNewRoot: SignedEvent<RotateEvent> = {
      event: body,
      sigs: await signEvent(body, [
        { alg: 'ML-DSA-65-Ed25519', privateKey: newRecovery.privateKey },
      ]),
      recoveryKey: encodePublicKey({ publicKey: newRecovery.publicKey, alg: 'ML-DSA-65-Ed25519' }),
    }
    expect(await verifyReset({ signed: signedByNewRoot, inception: icp.event })).toBe(false)
    const r = await foldLog({
      did,
      input: { chain: [icp, forgedRot, signedByNewRoot], events: [] },
    })
    expect(r.ok).toBe(false)

    const rootReset = await createReset({ seed: ownerSeed, profile: 0, gen: 1 })
    expect(await verifyReset({ signed: rootReset, inception: icp.event })).toBe(true)
  })

  test('ROW 3 (closed): the original recovery key authors a reset, and nothing claims otherwise', async () => {
    const icp = await createInception({ seed: ownerSeed, profile: 0 })
    const did = didFromInception(icp.event)
    const rot = await createRotate({
      seed: ownerSeed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const newRecovery = recoveryKeyOf(newRootSeed)
    const mutated: RotateWithRecovery = {
      ...rot.event,
      r: digestOf(encodePublicKey({ publicKey: newRecovery.publicKey, alg: 'ML-DSA-65-Ed25519' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    const oldReset = await createReset({ seed: ownerSeed, profile: 0, gen: 1 })
    const r = await foldLog({ did, input: { chain: [icp, forgedRot, oldReset], events: [] } })
    expect(r).toEqual({ ok: false, reason: 'malformed log', index: 0 })

    const plainRot = await createRotate({
      seed: ownerSeed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const control = await foldLog({
      did,
      input: { chain: [icp, plainRot, oldReset], events: [] },
    })
    expect(control.ok).toBe(true)
    if (!control.ok) return
    const resetState = control.states[2]
    if (resetState === undefined) throw new Error('expected a reset state')
    expect(resetState.gen).toBe(1)
    expect(control.states.every((state) => state.recovery === icp.event.r)).toBe(true)
  })
})
