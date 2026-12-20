import {
  authorityPath,
  type ControllerLog,
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  deriveKeyPair,
  keyTarget,
} from '@kokuin/controller'
import { compositePublicKey } from '@kokuin/crypto'
import {
  createIdentity,
  createSigningIdentityForDID,
  decodeSignedToken,
  randomIdentity,
  stringifyToken,
  verifyToken,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { fromB64U, fromUTF, toB64U } from '@sozai/codec'
import { HLC } from '@sozai/hlc'
import { expect, test } from 'vitest'

import {
  canonicalRecordClaim,
  createRecordVerifier,
  type RecordClaim,
  RecordOpSigningError,
  type SignedRecord,
  signRecordOp,
  verifyRecordOp,
  verifySignedRecord,
} from '../src/index.js'

const opKind = 'test/record-op'

async function controller() {
  const seed = new Uint8Array(32).fill(39)
  const inception = await createInception({ seed, profile: 0 })
  let log: ControllerLog = { chain: [inception], events: [] }
  const identity = await createControllerIdentity({ seed, profile: 0, log })
  const method = createControllerResolver({ loadLog: async () => log })
  const claim: RecordClaim = {
    type: 'test.entry',
    id: 'entry',
    owner: identity.id,
    hlc: HLC.serialize({ wallTime: 1, counter: 0, nodeID: identity.id }),
    payloadDigest: null,
    deleted: true,
    meta: {},
  }
  return {
    seed,
    inception,
    identity,
    method,
    claim,
    setLog: (next: ControllerLog) => {
      log = next
    },
  }
}

test('a hybrid controller signs an op accepted by every record verifier', async () => {
  const { identity, method, claim } = await controller()
  const signed = await signRecordOp({ identity, claim, opKind })
  const record: SignedRecord = { ...claim, payload: null, ...signed }
  const params = { opKind, methods: [method] }
  expect(decodeSignedToken(signed.opJWT).header.alg).toBe('ML-DSA-65-Ed25519')
  expect(await verifyRecordOp({ ...params, opJWT: signed.opJWT })).toMatchObject({
    issuer: identity.id,
    claim,
  })
  expect(await verifySignedRecord({ ...params, record })).toMatchObject({
    issuer: identity.id,
    claim,
  })
  expect(await createRecordVerifier(params)(record)).toMatchObject({ issuer: identity.id, claim })
})

test('a controller op is resolved again and refused after rotation and denial', async () => {
  const { seed, inception, identity, method, claim, setLog } = await controller()
  const { opJWT } = await signRecordOp({ identity, claim, opKind })
  const params = { opJWT, opKind, methods: [method] }
  expect(await verifyRecordOp(params)).not.toBeNull()
  expect(await verifyRecordOp(params)).not.toBeNull()
  const rotated = await createRotate({
    seed,
    profile: 0,
    did: identity.id,
    prior: inception.event,
    snapshot: { members: [], deny: [] },
  })
  setLog({ chain: [inception, rotated], events: [] })
  await expect(
    verifyToken({ payloadType: 'controller', token: opJWT, methods: [method] }),
  ).rejects.toThrow(/not current/)
  expect(await verifyRecordOp(params)).toBeNull()
  await expect(
    verifyToken({ payloadType: 'controller', token: opJWT, methods: [method], historic: true }),
  ).resolves.toMatchObject({ payload: { iss: identity.id } })
  const denied = await createRotate({
    seed,
    profile: 0,
    did: identity.id,
    prior: rotated.event,
    snapshot: { members: [], deny: [keyTarget(inception.event.k[0] as string)] },
  })
  setLog({ chain: [inception, rotated, denied], events: [] })
  await expect(
    verifyToken({ payloadType: 'controller', token: opJWT, methods: [method], historic: true }),
  ).rejects.toThrow(/has revoked/)
  expect(await verifyRecordOp(params)).toBeNull()
})

test('an EdDSA controller op signed by its real Ed25519 half is refused', async () => {
  const { seed, identity, method, claim, inception } = await controller()
  const pair = deriveKeyPair({
    seed,
    path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
    alg: 'ML-DSA-65-Ed25519',
  })
  const privateKey = pair.privateKey.subarray(32)
  const signer = createSigningIdentityForDID({
    id: identity.id,
    alg: 'EdDSA',
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
  })
  expect(signer.publicKey).toEqual(pair.publicKey.subarray(1952))
  const token = await signer.signToken({
    header: { kid: keyTarget(inception.event.k[0] as string) },
    payload: { kind: opKind, claim: toB64U(canonicalRecordClaim(claim)) },
  })
  expect(
    ed25519.verify(fromB64U(token.signature), fromUTF(token.data as string), signer.publicKey),
  ).toBe(true)
  await expect(
    verifyToken({ payloadType: 'controller', token, methods: [method] }),
  ).rejects.toThrow(/header algorithm does not match/)
  expect(
    await verifyRecordOp({ opJWT: stringifyToken(token), opKind, methods: [method] }),
  ).toBeNull()
  await expect(
    signRecordOp({
      identity: {
        ...signer,
        signToken: (params) => signer.signToken({ ...params, header: token.header }),
      },
      claim,
      opKind,
    }),
  ).rejects.toThrow(RecordOpSigningError)
})

test.each(['key', 'peer:4'] as const)(
  'a %s issuer cannot use the composite algorithm',
  async (method) => {
    const id =
      method === 'key'
        ? randomIdentity().id
        : (
            await createIdentity({
              didMethod: 'peer:4',
              keys: [
                { purpose: 'write', alg: 'EdDSA' },
                { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
                {
                  purpose: 'authority',
                  alg: 'ML-DSA-65-Ed25519',
                  privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
                },
              ],
            })
          ).id
    const privateKey = new Uint8Array(64).fill(7)
    const signer = createSigningIdentityForDID({
      id,
      alg: 'ML-DSA-65-Ed25519',
      privateKey,
      publicKey: compositePublicKey(privateKey),
    })
    const { claim: template } = await controller()
    const claim = { ...template, owner: id }
    const token = await signer.signToken({
      header: method === 'key' ? {} : { kid: '#key-0' },
      payload: { kind: opKind, claim: toB64U(canonicalRecordClaim(claim)) },
    })
    expect(await verifyRecordOp({ opJWT: stringifyToken(token), opKind })).toBeNull()
    await expect(
      signRecordOp({
        identity: {
          ...signer,
          signToken: (params) => signer.signToken({ ...params, header: token.header }),
        },
        claim,
        opKind,
      }),
    ).rejects.toThrow(RecordOpSigningError)
  },
)

test.each([
  ['ML-DSA', 0],
  ['Ed25519', 3309],
] as const)('a changed %s signature half is refused', async (_half, offset) => {
  const { identity, method, claim } = await controller()
  const { opJWT } = await signRecordOp({ identity, claim, opKind })
  const parts = opJWT.split('.')
  const signature = fromB64U(parts[2] as string)
  signature[offset] = (signature[offset] as number) ^ 1
  parts[2] = toB64U(signature)
  expect(await verifyRecordOp({ opJWT: parts.join('.'), opKind, methods: [method] })).toBeNull()
})
