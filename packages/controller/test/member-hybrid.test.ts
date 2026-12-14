import { readFileSync, writeFileSync } from 'node:fs'
import { createIdentity, createSigningIdentityForDID, stringifyToken } from '@kokuin/token'
import { expect, test } from 'vitest'

import { canonicalBytes, digestOf } from '../src/canonical.js'
import { foldEpochDetailed } from '../src/epoch.js'
import { createAdd, type EpochEvent } from '../src/epoch-events.js'
import { createInception, didFromInception, signEvent } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { encodeKey } from '../src/keys.js'
import { MAX_EVENT_BYTES } from '../src/limits.js'
import type { ControllerLog } from '../src/log.js'
import { createControllerResolver } from '../src/resolver.js'

const seed = new Uint8Array(32).fill(71)
const authorityPrivateKey = Uint8Array.from({ length: 64 }, (_, i) => i)
const privateKey = new Uint8Array(32).fill(31)
const member = await createIdentity({
  didMethod: 'peer:4',
  keys: [
    { purpose: 'write', alg: 'EdDSA', privateKey },
    { purpose: 'kem', alg: 'X-Wing', privateKey },
    { purpose: 'authority', alg: 'ML-DSA-65-Ed25519', privateKey: authorityPrivateKey },
  ],
})
if (member.authorityKey === null) throw new Error('Missing authority key')
const authorityKey = member.authorityKey
const icp = await createInception({ seed, profile: 0 })
const did = didFromInception(icp.event)
const initial = await foldLog({ did, input: { chain: [icp], events: [] } })
if (!initial.ok) throw new Error(initial.reason)
const key = encodeKey({ alg: 'EdDSA', publicKey: member.writeKey.publicKey })
const added = await createAdd({
  seed,
  profile: 0,
  did,
  head: initial.head,
  parents: [initial.head.epoch],
  member: { did: member.longForm, key, lease: 1_900_000_000 },
})
const add = digestOf(added.event)
const second = { ...added.event, lease: 1_900_000_001 }
const other = await createIdentity({
  didMethod: 'peer:4',
  keys: [
    { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(32) },
    { purpose: 'kem', alg: 'X-Wing', privateKey },
    { purpose: 'authority', alg: 'ML-DSA-65-Ed25519', privateKey: authorityPrivateKey },
  ],
})
second.did = other.longForm
second.key = encodeKey({ alg: 'EdDSA', publicKey: other.writeKey.publicKey })
const secondAdded = await createAdd({
  seed,
  profile: 0,
  did,
  head: initial.head,
  parents: [add],
  member: { did: second.did, key: second.key, lease: second.lease },
})
const targetAdd = digestOf(secondAdded.event)
const log: ControllerLog = { chain: [icp], events: [added, secondAdded] }
const cases = []
for (const t of ['ren', 'rmv', 'rev', 'add'] as const) {
  const fields =
    t === 'ren'
      ? { add: targetAdd, lease: 1_900_000_002 }
      : t === 'rmv'
        ? { add: targetAdd }
        : t === 'rev'
          ? { x: 'did:key:external' }
          : { did: second.did, key: second.key, lease: second.lease }
  const event = {
    v: 1,
    t,
    i: did,
    g: 0,
    e: initial.head.epoch,
    p: [targetAdd],
    crit: true,
    by: add,
    ...fields,
  } as EpochEvent
  for (const alg of ['ML-DSA-65-Ed25519', 'EdDSA'] as const) {
    const signed = {
      event,
      sigs: await signEvent(event, [
        { alg, privateKey: alg === 'EdDSA' ? privateKey : authorityPrivateKey },
      ]),
    }
    cases.push({
      name: `${t} ${alg}`,
      signed,
      accepted: alg !== 'EdDSA' && t !== 'add',
      reason:
        alg === 'EdDSA'
          ? 'invalid member signature'
          : t === 'add'
            ? 'only root may add a member'
            : null,
    })
  }
}
const realistic = {
  ...added.event,
  p: Array.from({ length: 16 }, (_, i) => digestOf(`parent-${i}`)).sort(),
}
const measurement = canonicalBytes(realistic).length
const grants = []
for (const alg of ['ML-DSA-65-Ed25519', 'EdDSA'] as const) {
  const signer = createSigningIdentityForDID({
    id: member.longForm,
    alg,
    publicKey: alg === 'EdDSA' ? member.writeKey.publicKey : authorityKey.publicKey,
    privateKey: alg === 'EdDSA' ? privateKey : authorityPrivateKey,
  })
  const token = await signer.signToken({
    header: { kid: alg === 'EdDSA' ? '#key-0' : '#key-2' },
    payload: {
      sub: did,
      aud: other.longForm,
      mbr: { add, g: 0 },
      act: 'write',
      res: 'doc/1',
      iat: 1_800_000_000,
      exp: 1_800_003_600,
    },
  })
  grants.push({ alg, token: stringifyToken(token), accepted: alg !== 'EdDSA' })
}
const impostor = await createIdentity({
  didMethod: 'peer:4',
  keys: [
    { purpose: 'write', alg: 'EdDSA', privateKey },
    { purpose: 'kem', alg: 'X-Wing', privateKey },
    { purpose: 'authority', alg: 'ML-DSA-65-Ed25519', privateKey: new Uint8Array(64).fill(99) },
  ],
})
const forged = await impostor.signAuthorityToken({
  payload: {
    sub: did,
    aud: other.longForm,
    mbr: { add, g: 0 },
    act: 'write',
    res: 'doc/1',
    iat: 1_800_000_000,
    exp: 1_800_003_600,
  },
})
grants.push({
  alg: 'same-leaf-different-authority',
  token: stringifyToken(forged),
  accepted: false,
})
const fixture = { did, memberDID: member.longForm, add, log, cases, grants, realistic, measurement }
const file = new URL('./fixtures/member-hybrid.json', import.meta.url)
if (process.env.UPDATE_MEMBER_HYBRID === '1')
  writeFileSync(file, `${JSON.stringify(fixture, null, 2)}\n`)
const shared = JSON.parse(readFileSync(file, 'utf8')) as typeof fixture

test('realistic add retains 25% body headroom', () => {
  console.log(`realistic add canonical body: ${measurement} B; limit: ${MAX_EVENT_BYTES} B`)
  expect(canonicalBytes(shared.realistic).length).toBe(shared.measurement)
  expect(measurement).toBeLessThanOrEqual(MAX_EVENT_BYTES / 1.25)
})
for (const c of shared.cases)
  test(c.name, async () => {
    const result = await foldLog({
      did: shared.did,
      input: { ...shared.log, events: [...shared.log.events, c.signed] },
    })
    if (!result.ok) throw new Error(result.reason)
    expect(result.applied.includes(digestOf(c.signed.event))).toBe(c.accepted)
    const detail = await foldEpochDetailed({
      did: shared.did,
      chainStates: initial.states,
      events: [...shared.log.events, c.signed],
    })
    if (!detail.ok) throw new Error(detail.reason)
    expect(detail.reasons.get(digestOf(c.signed.event)) ?? null).toBe(c.reason)
    if (c.accepted) expect(result.rejected).toBe(0)
  })
test('current and historical resolution expose separate leaf and authority keys', async () => {
  const resolver = createControllerResolver({ loadLog: async () => log })
  const params = { subject: did, member: { did: member.longForm, add, gen: 0 } }
  const keys = {
    leafKey: { alg: 'EdDSA', publicKey: member.writeKey.publicKey },
    authorityKey: { alg: 'ML-DSA-65-Ed25519', publicKey: authorityKey.publicKey },
  }
  expect(await resolver.resolveMember?.(params)).toEqual({ ...keys, lease: 1_900_000_000 })
  expect(await resolver.resolveMemberHistoric?.(params)).toEqual({
    ...keys,
    lease: 1_900_000_000,
    removed: false,
  })
})
