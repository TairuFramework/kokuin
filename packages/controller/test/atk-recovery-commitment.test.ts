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
import { encodeKey } from '../src/keys.js'

type ResignParams = { event: RotateEvent; seed: Uint8Array; keyGen: number; keySeq: number }

const ownerSeed = new Uint8Array(32).fill(1)
const newRootSeed = new Uint8Array(32).fill(77)

function recoveryKeyOf(seed: Uint8Array) {
  return deriveKeyPair({ seed, path: recoveryPath(0), alg: 'EdDSA' })
}

/** Re-sign a rotate body after mutating it, with the key the rotate reveals. */
async function resign({
  event,
  seed,
  keyGen,
  keySeq,
}: ResignParams): Promise<SignedEvent<RotateEvent>> {
  const key = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: keyGen, seq: keySeq }),
    alg: 'EdDSA',
  })
  return {
    event,
    sigs: await signEvent(
      event,
      [key.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
    ),
  }
}

// CLOSED by removing the field. `RotateEvent.r` was written, digested into the event, and read by
// nothing: `verifyReset` checked `inception.r` regardless, so the commitment could never move while
// `KeyState.recovery` cheerfully reported that it had. The alternative — a recovery co-signature on
// a rotate that changes `r` — was rejected because it costs the property the whole recovery design
// rests on: a reset anchors to the inception so a root holding only its seed can author one with no
// log knowledge at all, and a movable commitment means the root must read the log to learn which
// key to sign with. `recoveryPath(profile)` carries no index for the same reason.
//
// A rotate carrying `r` is now *refused* rather than ignored, so the field cannot come back as wire
// data nothing reads. Constructions below are byte-for-byte what they were — `r` is no longer in
// the type, so writing one needs a cast, which is the point. The assertions changed.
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

    // Mutate exactly one field: `r`. Everything else is the generator's own rotate. Re-signed with
    // the same revealed authority key the generator used — no recovery signature is added.
    const mutated: RotateWithRecovery = {
      ...rot.event,
      r: digestOf(encodeKey({ publicKey: newRecovery.publicKey, alg: 'EdDSA' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    const folded = await foldLog({ did, input: { chain: [icp, forgedRot], events: [] } })
    expect(folded).toEqual({ ok: false, reason: 'invalid rotate', index: 1 })

    // ROW 1 control: the same rotate with `r` left alone, re-signed by the same key at the same
    // position — so the rejection above is the `r` member and nothing about the re-signing.
    const control = await resign({ event: { ...rot.event }, seed: ownerSeed, keyGen: 0, keySeq: 1 })
    const controlFold = await foldLog({ did, input: { chain: [icp, control], events: [] } })
    expect(controlFold.ok).toBe(true)
    if (!controlFold.ok) return
    // And the folded recovery is the inception's, which is exactly what `verifyReset` enforces.
    // The state and the verifier no longer tell different stories.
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
      r: digestOf(encodeKey({ publicKey: newRecovery.publicKey, alg: 'EdDSA' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    // A reset authored by the key the log's *current* commitment names.
    const newRootReset = await createReset({ seed: newRootSeed, profile: 0, gen: 1 })
    // It has to anchor to THIS did's inception, so rebuild the body against it.
    const body: RotateEvent = { ...newRootReset.event, i: did, p: digestOf(icp.event) }
    const signedByNewRoot: SignedEvent<RotateEvent> = {
      event: body,
      sigs: await signEvent(
        body,
        [newRecovery.privateKey].map((privateKey) => ({ alg: 'EdDSA', privateKey })),
      ),
      recoveryKey: encodeKey({ publicKey: newRecovery.publicKey, alg: 'EdDSA' }),
    }
    expect(await verifyReset({ signed: signedByNewRoot, inception: icp.event })).toBe(false)
    const r = await foldLog({
      did,
      input: { chain: [icp, forgedRot, signedByNewRoot], events: [] },
    })
    expect(r.ok).toBe(false)

    // ROW 2 control: the *committed* recovery key authors the same shape of reset against the same
    // inception and it verifies — so the refusal above is the key and not the hand-built body.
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
      r: digestOf(encodeKey({ publicKey: newRecovery.publicKey, alg: 'EdDSA' })),
    }
    const forgedRot = await resign({ event: mutated, seed: ownerSeed, keyGen: 0, keySeq: 1 })

    // The key the owner believes they retired.
    const oldReset = await createReset({ seed: ownerSeed, profile: 0, gen: 1 })
    const r = await foldLog({ did, input: { chain: [icp, forgedRot, oldReset], events: [] } })
    // The r-carrying rotate no longer folds at all, so the log stops there.
    expect(r).toEqual({ ok: false, reason: 'invalid rotate', index: 1 })

    // ROW 3 control: the same reset by the same key over a log whose rotate carries no `r`. The
    // original recovery key still authors a reset — that is the property, and it is now the only
    // story the state tells, since `KeyState.recovery` is the inception's commitment throughout.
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
