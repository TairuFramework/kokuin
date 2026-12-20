import {
  type CryptoProvider,
  createSignatureAlgorithms,
  nobleCrypto,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { TEST_BLAKE3_DESCRIPTOR, testBlake3Sign, testBlake3Verify } from '@kokuin/test-utils'
import * as token from '@kokuin/token'
import { encodeMultibase, encodePublicKey } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { blake3 } from '@noble/hashes/blake3.js'
import { concatBytes } from '@sozai/bytes'
import { toB64U } from '@sozai/codec'
import { expect, test, vi } from 'vitest'

import { canonicalBytes } from '../src/canonical.js'
import {
  createInception,
  didFromInception,
  type EventCommon,
  keyTarget,
  signEvent,
  verifySignatures,
} from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { MEMBER_PIN_ALGORITHMS } from '../src/index.js'
import { decodeKey, tryDecodeKey, tryDecodeKeyIn } from '../src/keys.js'
import { memberCarriesKey } from '../src/members.js'
import { CONTROLLER_AGREEMENT_ALGORITHMS, CONTROLLER_SIGNING_ALGORITHMS } from '../src/policy.js'
import { memberFrom, signingKeyFrom } from '../src/state-resolver.js'
import { memberAuthorityKey, memberDID } from './member-fixture.js'

const algorithms = createSignatureAlgorithms([
  ...signatureAlgorithms.descriptors,
  TEST_BLAKE3_DESCRIPTOR,
])
const signing = ['EdDSA', 'X-TEST-BLAKE3']
const privateKey = new Uint8Array(32).fill(1)
const testSeed = new Uint8Array(32).fill(2)
const testPublicKey = blake3(testSeed, { dkLen: 48 })
const testKey = encodeMultibase(concatBytes([TEST_BLAKE3_DESCRIPTOR.multicodec, testPublicKey]))
const body: EventCommon = { v: 1, t: 'icp', g: 0, s: 0, crit: true }

const crypto: CryptoProvider = {
  ...nobleCrypto,
  async signBatch({ alg, items }) {
    if (alg !== 'X-TEST-BLAKE3') return nobleCrypto.signBatch({ alg, items })
    return items.map(({ privateKey, message }) => testBlake3Sign({ seed: privateKey, message }))
  },
  async verifyBatch(items) {
    return Promise.all(
      items.map((item) =>
        item.alg === 'X-TEST-BLAKE3' ? testBlake3Verify(item) : nobleCrypto.verify(item),
      ),
    )
  },
}

test('matches the whole codec prefix', () => {
  expect(
    tryDecodeKeyIn({
      value: encodeMultibase(
        concatBytes([new Uint8Array([0xed, 0x01, 0x80, 0x80]), new Uint8Array(32)]),
      ),
      signing,
      agreement: [],
      algorithms,
    }),
  ).toBeUndefined()
  expect(tryDecodeKeyIn({ value: testKey, signing, agreement: [], algorithms })).toEqual({
    alg: 'X-TEST-BLAKE3',
    publicKey: testPublicKey,
  })
  const wrongPrefix = encodeMultibase(
    concatBytes([new Uint8Array([0x80, 0x80, 0xc0, 0x02]), testPublicKey]),
  )
  expect(tryDecodeKeyIn({ value: wrongPrefix, signing, agreement: [], algorithms })).toBeUndefined()
  for (const length of [47, 49]) {
    const value = encodeMultibase(
      concatBytes([TEST_BLAKE3_DESCRIPTOR.multicodec, new Uint8Array(length)]),
    )
    expect(tryDecodeKeyIn({ value, signing, agreement: [], algorithms })).toBeUndefined()
  }
})

test('bounds the encoded key against the role policy before decoding', () => {
  const decode = vi.spyOn(token, 'decodeMultibase')
  expect(
    tryDecodeKeyIn({ value: `${testKey}${'1'.repeat(1700)}`, signing, agreement: [], algorithms }),
  ).toBeUndefined()
  expect(decode).not.toHaveBeenCalled()
  expect(tryDecodeKey(testKey)).toBeUndefined()
  expect(decode).toHaveBeenCalledOnce()
  decode.mockClear()
  expect(tryDecodeKeyIn({ value: testKey, signing: [], agreement: [], algorithms })).toBeUndefined()
  expect(decode).not.toHaveBeenCalled()
  expect(tryDecodeKeyIn({ value: testKey, signing, agreement: [], algorithms })).toEqual({
    alg: 'X-TEST-BLAKE3',
    publicKey: testPublicKey,
  })
  expect(decode).toHaveBeenCalledOnce()
  decode.mockRestore()
})

test('refuses keys outside the role policy', async () => {
  expect(CONTROLLER_SIGNING_ALGORITHMS).toEqual(['ML-DSA-65-Ed25519'])
  expect(CONTROLLER_AGREEMENT_ALGORITHMS).toEqual(['X-Wing'])
  expect(MEMBER_PIN_ALGORITHMS).toEqual(['EdDSA'])
  expect(MEMBER_PIN_ALGORITHMS).toBe(token.MEMBER_PIN_ALGORITHMS)
  const value = encodeMultibase(concatBytes([new Uint8Array([0x80, 0x24]), new Uint8Array(33)]))
  expect(tryDecodeKey(value)).toBeUndefined()
  expect(() => decodeKey(value)).toThrow(`Unrecognised key encoding: ${value}`)
  const sigs = [toB64U(testBlake3Sign({ seed: testSeed, message: canonicalBytes(body) }))]
  expect(await verifySignatures({ event: body, sigs, keys: [testKey], crypto, algorithms })).toBe(
    false,
  )
})

test('signs an event with each key under its own algorithm', async () => {
  expect(await signEvent(body, [{ alg: 'EdDSA', privateKey }])).toEqual([
    'tzj6JYjfLye5MAIv2cdKSXz4uMVrpGNiMCg-dqmjDZBRNauFL5csLswnM-creeh5hymJJLeQC7oqlLKOJX5DBA',
  ])
})

test('refuses an event whose k holds keys of two algorithms', async () => {
  const keys = [
    encodePublicKey({ alg: 'EdDSA', publicKey: ed25519.getPublicKey(privateKey) }),
    testKey,
    encodePublicKey({ alg: 'EdDSA', publicKey: ed25519.getPublicKey(privateKey) }),
  ]
  const event = { ...body, k: keys }
  const signBatch = vi.spyOn(crypto, 'signBatch')
  const sigs = await signEvent(
    event,
    [
      { alg: 'EdDSA', privateKey },
      { alg: 'X-TEST-BLAKE3', privateKey: testSeed },
      { alg: 'EdDSA', privateKey },
    ],
    { crypto },
  )
  expect(signBatch.mock.calls.map(([batch]) => [batch.alg, batch.items.length])).toEqual([
    ['EdDSA', 2],
    ['X-TEST-BLAKE3', 1],
  ])
  expect(sigs[1]).toBe(toB64U(testBlake3Sign({ seed: testSeed, message: canonicalBytes(event) })))
  const params = { event, keys, signing, crypto, algorithms }
  expect(await verifySignatures({ ...params, sigs })).toBe(false)
  expect(await verifySignatures({ ...params, sigs: sigs.slice(1) })).toBe(false)
  expect(
    await verifySignatures({
      ...params,
      sigs: [sigs[1] as string, sigs[0] as string, sigs[2] as string],
    }),
  ).toBe(false)
  expect(
    await verifySignatures({
      ...params,
      sigs: [sigs[0] as string, sigs[0] as string, sigs[2] as string],
    }),
  ).toBe(false)
  signBatch.mockRestore()
})

test('keeps member pin algorithms and resolver refusal messages', async () => {
  const signed = await createInception({ seed: privateKey, profile: 0 })
  const did = didFromInception(signed.event)
  const folded = await foldLog({ did, input: { chain: [signed], events: [] } })
  if (!folded.ok) throw new Error(folded.reason)
  const head = { ...folded.head, members: new Map(folded.head.members) }
  const publicKey = ed25519.getPublicKey(privateKey)
  const key = encodePublicKey({ alg: 'EdDSA', publicKey })
  const query = { did: memberDID(key), add: 'member-add', gen: 0 }
  const agreement = encodePublicKey({ alg: 'X-Wing', publicKey: new Uint8Array(1216).fill(3) })
  const es256 = encodeMultibase(
    concatBytes([new Uint8Array([0x80, 0x24]), new Uint8Array(33).fill(2)]),
  )
  for (const [key, message] of [
    [
      agreement,
      `Controller ${did} ${query.did} is not an effective management member: pinned key is not Ed25519: X-Wing`,
    ],
    [es256, `Unrecognised key encoding: ${es256}`],
    [testKey, `Unrecognised key encoding: ${testKey}`],
    ['malformed', 'Unrecognised key encoding: malformed'],
  ]) {
    if (key === undefined || message === undefined) throw new Error('Missing refusal case')
    head.members.set(query.add, {
      ...query,
      key,
      lease: 1000,
      effective: true,
      removed: false,
    })
    expect(() => memberFrom(did, head, query)).toThrow(message)
  }
  head.members.set(query.add, {
    ...query,
    key,
    lease: 1000,
    effective: true,
    removed: false,
  })
  expect(memberFrom(did, head, query)).toEqual({
    leafKey: { alg: 'EdDSA', publicKey },
    authorityKey: memberAuthorityKey(query.did),
    lease: 1000,
  })
  expect(memberCarriesKey(`did:key:${key}`, key)).toBe(false)
  expect(memberCarriesKey(`did:key:${es256}`, es256)).toBe(false)
  expect(memberCarriesKey(`did:key:${key}`, es256)).toBe(false)
  for (const encoded of [es256, testKey, agreement]) {
    head.keys = [encoded]
    expect(() =>
      signingKeyFrom({
        did,
        view: { ...folded, head },
        header: { keyPurpose: 'authority', kid: keyTarget(encoded) },
      }),
    ).toThrow(
      encoded === agreement
        ? `Controller ${did} signing key is not a signature algorithm: X-Wing`
        : `Unrecognised key encoding: ${encoded}`,
    )
  }
})

test.each([0, 1, 3])(
  'refuses a signing batch returning %i signatures for two keys',
  async (count) => {
    const provider: CryptoProvider = {
      ...nobleCrypto,
      async signBatch(params) {
        const signatures = await nobleCrypto.signBatch(params)
        return [...signatures, ...signatures].slice(0, count)
      },
    }
    await expect(
      signEvent(
        body,
        [
          { alg: 'EdDSA', privateKey },
          { alg: 'EdDSA', privateKey: testSeed },
        ],
        { crypto: provider },
      ),
    ).rejects.toThrow(`Signing provider returned ${count} signatures for 2 EdDSA keys`)
  },
)
