import {
  createIdentity,
  createPeer4DocumentMethod,
  decodeSignedToken,
  getDIDForKey,
  isDIDDocumentMissingError,
  normalizeDID,
  randomIdentity,
  type SigningIdentity,
  stringifyToken,
  verifyToken,
} from '@kokuin/token'
import { p256 } from '@noble/curves/nist.js'
import { blake3 } from '@noble/hashes/blake3.js'
import { b64uFromUTF, fromB64U, fromUTF, toB64U, toUTF } from '@sozai/codec'
import { HLC } from '@sozai/hlc'
import { canonicalStringify } from '@sozai/json'
import { describe, expect, test, vi } from 'vitest'

import {
  canonicalRecordClaim,
  createRecordVerifier,
  isRecordClaim,
  MAX_RECORD_ID_LENGTH,
  RECORD_OP_ALGORITHMS,
  type RecordClaim,
  RecordClaimError,
  rangeLeaf,
  recordClaimDigest,
  recordPayloadDigest,
  recordPayloadMatches,
  type SignedRecord,
  signRecordOp,
  verifyRecordOp,
  verifySignedRecord,
} from '../src/index.js'

const TEST_OP_KIND = 'test/record-op'

type TestIdentity = SigningIdentity

async function liveClaim(identity: TestIdentity, payload: Uint8Array): Promise<RecordClaim> {
  return {
    type: 'credential.entry',
    id: 'entry-1',
    owner: normalizeDID(identity.id),
    hlc: HLC.serialize({ wallTime: Date.now(), counter: 0, nodeID: identity.id }),
    payloadDigest: await recordPayloadDigest({ payload }),
    deleted: false,
    meta: { keyID: 'key-1', keyVersion: 1 },
  }
}

async function signedRecord(
  identity: TestIdentity,
  claim: RecordClaim,
  payload: Uint8Array | null,
): Promise<SignedRecord> {
  const { opJWT, opHash } = await signRecordOp({
    identity,
    claim,
    opKind: TEST_OP_KIND,
  })
  return {
    type: claim.type,
    id: claim.id,
    owner: claim.owner,
    hlc: claim.hlc,
    payload,
    opJWT,
    opHash,
  }
}

async function signRaw(identity: TestIdentity, payload: Record<string, unknown>): Promise<string> {
  return stringifyToken(await identity.signToken({ payload, embedLongForm: true }))
}

describe('canonicalRecordClaim', () => {
  test('sorts object keys recursively and keeps array order', () => {
    const claim: RecordClaim = {
      type: 't',
      id: 'i',
      owner: 'did:key:o',
      hlc: 'h',
      payloadDigest: null,
      deleted: true,
      meta: { z: [3, 1, { b: 1, a: 2 }], a: 'x' },
    }
    expect(toUTF(canonicalRecordClaim(claim))).toBe(
      '{"deleted":true,"hlc":"h","id":"i","meta":{"a":"x","z":[3,1,{"a":2,"b":1}]},"owner":"did:key:o","payloadDigest":null,"type":"t"}',
    )
  })

  test('is independent of the key order the claim was written in', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const reordered = Object.fromEntries(Object.entries(claim).reverse()) as RecordClaim
    expect(canonicalRecordClaim(reordered)).toEqual(canonicalRecordClaim(claim))
  })

  test('refuses a claim whose meta has no lossless JSON form', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    expect(() => canonicalRecordClaim({ ...claim, meta: { lost: undefined } })).toThrow(
      RecordClaimError,
    )
    expect(() => canonicalRecordClaim({ ...claim, meta: { n: Number.NaN } })).toThrow(
      RecordClaimError,
    )
    expect(() => canonicalRecordClaim({ ...claim, meta: { n: -0 } })).toThrow(RecordClaimError)
  })

  test('refuses a claim whose meta holds -0 inside an array or nested object', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    expect(() => canonicalRecordClaim({ ...claim, meta: { list: [1, -0] } })).toThrow(
      RecordClaimError,
    )
    expect(() => canonicalRecordClaim({ ...claim, meta: { a: { b: -0 } } })).toThrow(
      RecordClaimError,
    )
  })

  test('refuses a claim whose meta is cyclic with RecordClaimError', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const meta: Record<string, unknown> = {}
    meta.self = meta
    expect(() => canonicalRecordClaim({ ...claim, meta })).toThrow(RecordClaimError)
  })

  test('refuses a claim whose meta has an accessor property', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const meta = {}
    Object.defineProperty(meta, 'x', { get: () => 1, enumerable: true })
    expect(() => canonicalRecordClaim({ ...claim, meta })).toThrow(RecordClaimError)
  })

  test('isRecordClaim rejects a sparse array in meta', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    // biome-ignore lint/suspicious/noSparseArray: the hole is the case under test
    expect(isRecordClaim({ ...claim, meta: { list: [, 1] } })).toBe(false)
  })
})

describe('recordPayloadDigest', () => {
  test('hashes exact bytes, and a tombstone has no digest', async () => {
    const encoder = new TextEncoder()
    expect(await recordPayloadDigest({ payload: null })).toBeNull()
    expect(await recordPayloadDigest({ payload: encoder.encode('{"a":1}') })).toBe(
      await recordPayloadDigest({ payload: encoder.encode('{"a":1}') }),
    )
    expect(await recordPayloadDigest({ payload: encoder.encode('{"a":1}') })).not.toBe(
      await recordPayloadDigest({ payload: encoder.encode('{ "a": 1 }') }),
    )
  })
})

describe('signRecordOp / verifyRecordOp', () => {
  test('signs canonical claim bytes and verifies the bound issuer', async () => {
    const identity = randomIdentity()
    const payload = new TextEncoder().encode('secret bytes')
    const claim: RecordClaim = {
      type: 'credential.entry',
      id: 'entry-1',
      owner: normalizeDID(identity.id),
      hlc: HLC.serialize({ wallTime: Date.now(), counter: 0, nodeID: identity.id }),
      payloadDigest: await recordPayloadDigest({ payload }),
      deleted: false,
      meta: { keyID: 'key-1', keyVersion: 1 },
    }
    const signed = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    expect(await verifyRecordOp({ opJWT: signed.opJWT, opKind: TEST_OP_KIND })).toEqual({
      issuer: normalizeDID(identity.id),
      claim,
      contentDigest: await recordClaimDigest({ claim }),
      opHash: signed.opHash,
    })
    expect(await verifyRecordOp({ opJWT: `${signed.opJWT}x`, opKind: TEST_OP_KIND })).toBeNull()
  })

  test('one identity is called one at a time, in call order, and a failure frees the queue', async () => {
    const identity = randomIdentity()
    const order: Array<string> = []
    let active = false
    let failNext = true
    const signer: SigningIdentity = {
      ...identity,
      async signToken({ payload, ...options }) {
        if (active) throw new Error('Overlapping signer call')
        active = true
        try {
          order.push(String(payload.claim))
          await new Promise((resolve) => setTimeout(resolve, 1))
          if (failNext) {
            failNext = false
            throw new Error('Device refused')
          }
          return await identity.signToken({ payload, ...options })
        } finally {
          active = false
        }
      },
    }
    const claims = await Promise.all(
      [1, 2, 3, 4].map(async (byte) => await liveClaim(identity, new Uint8Array([byte]))),
    )
    const results = await Promise.allSettled(
      claims.map((claim) => signRecordOp({ identity: signer, claim, opKind: TEST_OP_KIND })),
    )

    expect(results.map((result) => result.status)).toEqual([
      'rejected',
      'fulfilled',
      'fulfilled',
      'fulfilled',
    ])
    expect(order).toEqual(claims.map((claim) => toB64U(canonicalRecordClaim(claim))))
  })

  test('the signed token carries the canonical claim bytes under the domain marker', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([7]))
    const { opJWT } = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    const body = JSON.parse(toUTF(fromB64U(opJWT.split('.')[1] as string)))
    expect(body.kind).toBe(TEST_OP_KIND)
    expect(fromB64U(body.claim)).toEqual(canonicalRecordClaim(claim))
  })

  test.each([
    ['expiry', { exp: Math.floor(Date.now() / 1000) + 3600 }, {}],
    ['not-before', { nbf: Math.floor(Date.now() / 1000) - 10 }, {}],
    ['extra payload', { extra: 'value' }, {}],
    ['extra header', {}, { extra: 'value' }],
  ])('rejects a signed record op with %s', async (_name, extraPayload, header) => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([7]))
    const opJWT = stringifyToken(
      await identity.signToken({
        payload: {
          kind: TEST_OP_KIND,
          claim: toB64U(canonicalRecordClaim(claim)),
          ...extraPayload,
        },
        embedLongForm: true,
        header,
      }),
    )
    expect(await verifyRecordOp({ opJWT, opKind: TEST_OP_KIND })).toBeNull()
  })

  test('signs and verifies a tombstone with a null digest', async () => {
    const identity = randomIdentity()
    const claim: RecordClaim = {
      ...(await liveClaim(identity, new Uint8Array([1]))),
      payloadDigest: null,
      deleted: true,
      meta: {},
    }
    const signed = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    expect(await verifyRecordOp({ opJWT: signed.opJWT, opKind: TEST_OP_KIND })).toEqual({
      issuer: normalizeDID(identity.id),
      claim,
      contentDigest: await recordClaimDigest({ claim }),
      opHash: signed.opHash,
    })
  })

  test('opHash addresses the exact token and survives a serialization round trip', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1, 2, 3]))
    const signed = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    const replayed = JSON.parse(JSON.stringify(signed)) as Pick<SignedRecord, 'opJWT' | 'opHash'>
    const verified = await verifyRecordOp({ opJWT: replayed.opJWT, opKind: TEST_OP_KIND })
    expect(verified?.opHash).toBe(signed.opHash)
    const again = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    expect(again).toEqual(signed)
    const changed = await signRecordOp({
      identity,
      claim: {
        ...claim,
        meta: { keyID: 'key-1', keyVersion: 2 },
      },
      opKind: TEST_OP_KIND,
    })
    expect(changed.opHash).not.toBe(signed.opHash)
  })

  test('the issuer comes from the verified signature, not from the claim', async () => {
    const author = randomIdentity()
    const victim = randomIdentity()
    const claim = {
      ...(await liveClaim(author, new Uint8Array([1]))),
      owner: normalizeDID(victim.id),
    }
    const verified = await verifyRecordOp({
      opJWT: (await signRecordOp({ identity: author, claim, opKind: TEST_OP_KIND })).opJWT,
      opKind: TEST_OP_KIND,
    })
    expect(verified?.issuer).toBe(normalizeDID(author.id))
    expect(verified?.claim.owner).toBe(normalizeDID(victim.id))
  })

  test('one issuer with two signing keys produces two distinct range holders', async () => {
    const identity = await createIdentity({
      didMethod: 'peer:4',
      keys: [
        { purpose: 'sig', alg: 'EdDSA' },
        { purpose: 'sig', alg: 'EdDSA' },
      ],
    })
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const encoded = toB64U(canonicalRecordClaim(claim))
    const copies = await Promise.all(
      ['#key-0', '#key-1'].map(async (kid) => {
        const opJWT = stringifyToken(
          await identity.signToken({
            payload: { kind: TEST_OP_KIND, claim: encoded },
            embedLongForm: false,
            kid,
          }),
        )
        return {
          type: claim.type,
          id: claim.id,
          owner: claim.owner,
          hlc: claim.hlc,
          payload: new Uint8Array([1]),
          opJWT,
          opHash: toB64U(blake3(fromUTF(`${opJWT.length}:${opJWT}`), { dkLen: 32 })),
        }
      }),
    )
    expect(
      (
        await verifySignedRecord({
          record: copies[0] as SignedRecord,
          opKind: TEST_OP_KIND,
          methods: [createPeer4DocumentMethod({ load: async () => identity.longForm })],
        })
      )?.issuer,
    ).toBe(claim.owner)
    expect(
      (
        await verifySignedRecord({
          record: copies[1] as SignedRecord,
          opKind: TEST_OP_KIND,
          methods: [createPeer4DocumentMethod({ load: async () => identity.longForm })],
        })
      )?.issuer,
    ).toBe(claim.owner)
    const base = {
      key: { type: claim.type, owner: claim.owner, id: claim.id },
      decisionHLC: claim.hlc,
      contentDigest: await recordClaimDigest({ claim }),
    }
    const first = await rangeLeaf({
      decision: { ...base, copies: [copies[0] as SignedRecord] },
      policy: { kind: 'lww' },
    })
    const second = await rangeLeaf({
      decision: { ...base, copies: [copies[1] as SignedRecord] },
      policy: { kind: 'lww' },
    })
    const both = await rangeLeaf({ decision: { ...base, copies }, policy: { kind: 'lww' } })
    expect(first?.opHash).not.toBe(second?.opHash)
    expect(both?.signers).toHaveLength(2)
  })

  test('refuses to sign a malformed claim', async () => {
    const identity = randomIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    await expect(
      signRecordOp({
        identity,
        claim: { ...claim, payloadDigest: null },
        opKind: TEST_OP_KIND,
      }),
    ).rejects.toThrow(RecordClaimError)
    await expect(
      signRecordOp({
        identity,
        claim: { ...claim, deleted: true },
        opKind: TEST_OP_KIND,
      }),
    ).rejects.toThrow(RecordClaimError)
  })

  test('an id is at most MAX_RECORD_ID_LENGTH UTF-16 units', async () => {
    const identity = randomIdentity()
    const atBound = { ...(await liveClaim(identity, new Uint8Array([1]))), id: 'x'.repeat(1024) }
    const past = { ...atBound, id: 'x'.repeat(1025) }
    expect(MAX_RECORD_ID_LENGTH).toBe(1024)
    expect(isRecordClaim(atBound)).toBe(true)
    expect(isRecordClaim(past)).toBe(false)
    await expect(signRecordOp({ identity, claim: past, opKind: TEST_OP_KIND })).rejects.toThrow(
      RecordClaimError,
    )
    const token = await signRaw(identity, {
      kind: TEST_OP_KIND,
      claim: toB64U(fromUTF(canonicalStringify(past))),
    })
    expect(await verifyRecordOp({ opJWT: token, opKind: TEST_OP_KIND })).toBeNull()
  })

  test('an owner has one spelling: a long-form peer:4 owner is refused', async () => {
    const peer4 = await createIdentity({
      didMethod: 'peer:4',
      keys: [{ purpose: 'sig', alg: 'EdDSA' }],
    })
    expect(peer4.longForm).not.toBe(peer4.id)
    expect(normalizeDID(peer4.longForm)).toBe(peer4.id)
    const short = await liveClaim(peer4, new Uint8Array([1]))
    const long = { ...short, owner: peer4.longForm }
    expect(isRecordClaim(short)).toBe(true)
    expect(isRecordClaim(long)).toBe(false)
    await expect(
      signRecordOp({ identity: peer4, claim: long, opKind: TEST_OP_KIND }),
    ).rejects.toThrow(RecordClaimError)
    const token = await signRaw(peer4, {
      kind: TEST_OP_KIND,
      claim: toB64U(fromUTF(canonicalStringify(long))),
    })
    expect(await verifyRecordOp({ opJWT: token, opKind: TEST_OP_KIND })).toBeNull()
    expect(
      (
        await verifyRecordOp({
          opJWT: (
            await signRecordOp({ identity: peer4, claim: short, opKind: TEST_OP_KIND })
          ).opJWT,
          opKind: TEST_OP_KIND,
          methods: [createPeer4DocumentMethod({ load: async () => peer4.longForm })],
        })
      )?.claim,
    ).toEqual(short)
  })

  describe('rejects', () => {
    test('an unsigned token', async () => {
      const identity = randomIdentity()
      const claim = await liveClaim(identity, new Uint8Array([1]))
      const header = b64uFromUTF(JSON.stringify({ typ: 'JWT', alg: 'none' }))
      const body = b64uFromUTF(
        JSON.stringify({
          iss: identity.id,
          kind: TEST_OP_KIND,
          claim: toB64U(canonicalRecordClaim(claim)),
        }),
      )
      expect(await verifyRecordOp({ opJWT: `${header}.${body}.`, opKind: TEST_OP_KIND })).toBeNull()
    })

    test('garbage', async () => {
      expect(await verifyRecordOp({ opJWT: '', opKind: TEST_OP_KIND })).toBeNull()
      expect(await verifyRecordOp({ opJWT: 'not.a.token', opKind: TEST_OP_KIND })).toBeNull()
    })

    test('a signature over a different body', async () => {
      const identity = randomIdentity()
      const claim = await liveClaim(identity, new Uint8Array([1]))
      const [header, , signature] = (
        await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
      ).opJWT.split('.')
      const forged = b64uFromUTF(
        JSON.stringify({
          iss: identity.id,
          kind: TEST_OP_KIND,
          claim: toB64U(canonicalRecordClaim({ ...claim, id: 'entry-2' })),
        }),
      )
      expect(
        await verifyRecordOp({ opJWT: `${header}.${forged}.${signature}`, opKind: TEST_OP_KIND }),
      ).toBeNull()
    })

    test('a wrong domain marker', async () => {
      const identity = randomIdentity()
      const claim = toB64U(canonicalRecordClaim(await liveClaim(identity, new Uint8Array([1]))))
      expect(
        await verifyRecordOp({
          opJWT: await signRaw(identity, { kind: 'test/other', claim }),
          opKind: TEST_OP_KIND,
        }),
      ).toBeNull()
      expect(
        await verifyRecordOp({ opJWT: await signRaw(identity, { claim }), opKind: TEST_OP_KIND }),
      ).toBeNull()
    })

    test('a claim spelled outside its canonical bytes', async () => {
      const identity = randomIdentity()
      const claim = await liveClaim(identity, new Uint8Array([1]))
      const spaced = new TextEncoder().encode(JSON.stringify(claim, null, 1))
      const token = await signRaw(identity, { kind: TEST_OP_KIND, claim: toB64U(spaced) })
      expect(await verifyRecordOp({ opJWT: token, opKind: TEST_OP_KIND })).toBeNull()
      const canonical = await signRaw(identity, {
        kind: TEST_OP_KIND,
        claim: toB64U(canonicalRecordClaim(claim)),
      })
      expect((await verifyRecordOp({ opJWT: canonical, opKind: TEST_OP_KIND }))?.claim).toEqual(
        claim,
      )
    })

    test.each([
      [
        'a duplicate key',
        (text: string) => text.replace('"id":"entry-1"', '"id":"entry-1","id":"entry-1"'),
      ],
      [
        'an escaped plain character',
        (text: string) => text.replace('"entry-1"', '"\\u0065ntry-1"'),
      ],
      [
        'a number spelled 1.0',
        (text: string) => text.replace('"keyVersion":1', '"keyVersion":1.0'),
      ],
    ])('a claim spelled non-canonically: %s', async (_label, respell) => {
      const identity = randomIdentity()
      const claim = await liveClaim(identity, new Uint8Array([1]))
      const canonical = toUTF(canonicalRecordClaim(claim))
      const respelled = respell(canonical)
      expect(respelled).not.toBe(canonical)
      expect(JSON.parse(respelled)).toEqual(claim)
      const token = await signRaw(identity, {
        kind: TEST_OP_KIND,
        claim: toB64U(new TextEncoder().encode(respelled)),
      })
      expect(await verifyRecordOp({ opJWT: token, opKind: TEST_OP_KIND })).toBeNull()
    })

    test.each([
      ['signature', 2],
      ['payload', 1],
    ])('a token re-spelled with padding on its %s segment', async (_segment, index) => {
      const identity = randomIdentity()
      for (let length = 1; length <= 4; length++) {
        const claim = {
          ...(await liveClaim(identity, new Uint8Array([1]))),
          id: 'e'.repeat(length),
        }
        const { opJWT } = await signRecordOp({
          identity,
          claim,
          opKind: TEST_OP_KIND,
        })
        const segments = opJWT.split('.')
        const segment = segments[index] as string
        const padding = '='.repeat((4 - (segment.length % 4)) % 4)
        if (padding === '') {
          continue
        }
        expect(fromB64U(`${segment}${padding}`)).toEqual(fromB64U(segment))
        segments[index] = `${segment}${padding}`
        expect(await verifyRecordOp({ opJWT: segments.join('.'), opKind: TEST_OP_KIND })).toBeNull()
        return
      }
      throw new Error('no claim length left room for padding on this segment')
    })

    test('a token with padding appended to its header segment', async () => {
      const identity = randomIdentity()
      const { opJWT } = await signRecordOp({
        identity,
        claim: await liveClaim(identity, new Uint8Array([1])),
        opKind: TEST_OP_KIND,
      })
      const [header, payload, signature] = opJWT.split('.') as [string, string, string]
      expect(header.length % 4).toBe(0)
      expect(
        await verifyRecordOp({
          opJWT: `${header}==.${payload}.${signature}`,
          opKind: TEST_OP_KIND,
        }),
      ).toBeNull()
      expect(
        await verifyRecordOp({ opJWT: `${header}=.${payload}.${signature}`, opKind: TEST_OP_KIND }),
      ).toBeNull()
    })

    test('the signature segment followed by padding', async () => {
      const identity = randomIdentity()
      const { opJWT } = await signRecordOp({
        identity,
        claim: await liveClaim(identity, new Uint8Array([1])),
        opKind: TEST_OP_KIND,
      })
      expect(await verifyRecordOp({ opJWT: `${opJWT}==`, opKind: TEST_OP_KIND })).toBeNull()
    })

    test('a claim carried as JSON rather than bytes', async () => {
      const identity = randomIdentity()
      const claim = await liveClaim(identity, new Uint8Array([1]))
      expect(
        await verifyRecordOp({
          opJWT: await signRaw(identity, { kind: TEST_OP_KIND, claim }),
          opKind: TEST_OP_KIND,
        }),
      ).toBeNull()
    })

    test.each([
      ['a missing field', (claim: Record<string, unknown>) => ({ ...claim, meta: undefined })],
      ['an extra field', (claim: Record<string, unknown>) => ({ ...claim, extra: 1 })],
      ['a non-string id', (claim: Record<string, unknown>) => ({ ...claim, id: 1 })],
      ['an array meta', (claim: Record<string, unknown>) => ({ ...claim, meta: [] })],
      [
        'a live op without a digest',
        (claim: Record<string, unknown>) => ({ ...claim, payloadDigest: null }),
      ],
      [
        'a tombstone with a digest',
        (claim: Record<string, unknown>) => ({ ...claim, deleted: true }),
      ],
    ])('a malformed claim: %s', async (_label, mutate) => {
      const identity = randomIdentity()
      const claim = mutate(await liveClaim(identity, new Uint8Array([1])))
      const bytes = new TextEncoder().encode(canonicalJSONForTest(claim))
      const token = await signRaw(identity, { kind: TEST_OP_KIND, claim: toB64U(bytes) })
      expect(await verifyRecordOp({ opJWT: token, opKind: TEST_OP_KIND })).toBeNull()
    })
  })
})

describe('verifySignedRecord / recordPayloadMatches', () => {
  test('accepts a record its op speaks for', async () => {
    const identity = randomIdentity()
    const payload = new Uint8Array([9, 9])
    const claim = await liveClaim(identity, payload)
    const record = await signedRecord(identity, claim, payload)
    const verified = await verifySignedRecord({ record, opKind: TEST_OP_KIND })
    expect(verified).toEqual({
      issuer: normalizeDID(identity.id),
      claim,
      contentDigest: await recordClaimDigest({ claim }),
      opHash: record.opHash,
    })
    expect(await recordPayloadMatches({ record, claim })).toBe(true)
  })

  test('rejects an owner the op did not sign', async () => {
    const identity = randomIdentity()
    const payload = new Uint8Array([1])
    const record = await signedRecord(identity, await liveClaim(identity, payload), payload)
    const takeover = { ...record, owner: normalizeDID(randomIdentity().id) }
    expect(await verifySignedRecord({ record: takeover, opKind: TEST_OP_KIND })).toBeNull()
  })

  test.each([
    ['type', { type: 'credential.key' }],
    ['id', { id: 'entry-2' }],
    ['hlc', { hlc: HLC.serialize({ wallTime: 1, counter: 0, nodeID: 'n' }) }],
    ['opHash', { opHash: 'forged' }],
  ])('rejects a record whose %s differs from its op', async (_field, change) => {
    const identity = randomIdentity()
    const payload = new Uint8Array([1])
    const record = await signedRecord(identity, await liveClaim(identity, payload), payload)
    expect(
      await verifySignedRecord({ record: { ...record, ...change }, opKind: TEST_OP_KIND }),
    ).toBeNull()
  })

  test('rejects a record whose op token was altered', async () => {
    const identity = randomIdentity()
    const payload = new Uint8Array([1])
    const record = await signedRecord(identity, await liveClaim(identity, payload), payload)
    expect(
      await verifySignedRecord({
        record: { ...record, opJWT: `${record.opJWT}x` },
        opKind: TEST_OP_KIND,
      }),
    ).toBeNull()
  })

  test('a payload digest mismatch fails the payload check', async () => {
    const identity = randomIdentity()
    const payload = new Uint8Array([1])
    const claim = await liveClaim(identity, payload)
    const record = await signedRecord(identity, claim, payload)
    expect(
      await recordPayloadMatches({
        record: { ...record, payload: new Uint8Array([2]) },
        claim,
      }),
    ).toBe(false)
    expect(await recordPayloadMatches({ record: { ...record, payload: null }, claim })).toBe(false)
  })

  test('a tombstone matches only an absent payload', async () => {
    const identity = randomIdentity()
    const claim: RecordClaim = {
      ...(await liveClaim(identity, new Uint8Array([1]))),
      payloadDigest: null,
      deleted: true,
    }
    const record = await signedRecord(identity, claim, null)
    expect(await verifySignedRecord({ record, opKind: TEST_OP_KIND })).not.toBeNull()
    expect(await recordPayloadMatches({ record, claim })).toBe(true)
    expect(
      await recordPayloadMatches({
        record: { ...record, payload: new Uint8Array() },
        claim,
      }),
    ).toBe(false)
  })
})

function canonicalJSONForTest(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJSONForTest).join(',')}]`
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJSONForTest(item)}`).join(',')}}`
}

test('record ops verify only in their signing replay domain', async () => {
  const identity = randomIdentity()
  const claim = await liveClaim(identity, new Uint8Array([1]))
  const signed = await signRecordOp({ identity, claim, opKind: 'a/op' })
  expect(await verifyRecordOp({ opJWT: signed.opJWT, opKind: 'a/op' })).not.toBeNull()
  expect(await verifyRecordOp({ opJWT: signed.opJWT, opKind: 'b/op' })).toBeNull()
})

test('refuses a record op whose header names an algorithm outside the record op policy', async () => {
  expect(RECORD_OP_ALGORITHMS).toEqual(['EdDSA', 'ML-DSA-65-Ed25519'])
  const privateKey = new Uint8Array(32).fill(3)
  const iss = getDIDForKey({ alg: 'ES256', publicKey: p256.getPublicKey(privateKey) })
  const claim = await liveClaim(randomIdentity(), new Uint8Array([1]))
  const header = b64uFromUTF(JSON.stringify({ alg: 'ES256', typ: 'JWT' }))
  const payload = b64uFromUTF(
    JSON.stringify({ iss, kind: TEST_OP_KIND, claim: toB64U(canonicalRecordClaim(claim)) }),
  )
  const data = `${header}.${payload}`
  const opJWT = `${data}.${toB64U(p256.sign(fromUTF(data), privateKey))}`
  expect(await verifyToken({ token: opJWT })).toHaveProperty('verifiedPublicKey')
  expect(await verifyRecordOp({ opJWT, opKind: TEST_OP_KIND })).toBeNull()
})

describe('peer4 document record ops', () => {
  const peerIdentity = () =>
    createIdentity({ didMethod: 'peer:4', keys: [{ purpose: 'sig', alg: 'EdDSA' }] })

  test('record op issuer is the short form', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const { opJWT } = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    expect(decodeSignedToken(opJWT).payload.iss).toBe(identity.id)
  })

  test('verifyRecordOp resolves a short-form issuer through methods', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const { opJWT } = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    const load = vi.fn(async () => identity.longForm)
    expect(
      await verifyRecordOp({
        opJWT,
        opKind: TEST_OP_KIND,
        methods: [createPeer4DocumentMethod({ load })],
      }),
    ).toMatchObject({ issuer: identity.id, claim })
    expect(load).toHaveBeenCalledWith(identity.id)
  })

  test('verifyRecordOp rethrows DIDDocumentMissingError', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const record = await signedRecord(identity, claim, new Uint8Array([1]))
    const methods = [createPeer4DocumentMethod({ load: async () => undefined })]
    await expect(
      verifyRecordOp({ opJWT: record.opJWT, opKind: TEST_OP_KIND, methods }),
    ).rejects.toSatisfy(isDIDDocumentMissingError)
    await expect(verifySignedRecord({ record, opKind: TEST_OP_KIND, methods })).rejects.toSatisfy(
      isDIDDocumentMissingError,
    )
    const verify = createRecordVerifier({ opKind: TEST_OP_KIND, methods })
    await expect(verify(record)).rejects.toSatisfy(isDIDDocumentMissingError)
  })

  test('record op with a long-form peer4 issuer is rejected', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const opJWT = await signRaw(identity, {
      kind: TEST_OP_KIND,
      claim: toB64U(canonicalRecordClaim(claim)),
    })
    expect(await verifyRecordOp({ opJWT, opKind: TEST_OP_KIND })).toBeNull()
  })

  test('short-form record op is memoised with a peer method registered', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const { opJWT } = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    const load = vi.fn(async () => identity.longForm)
    const methods = [createPeer4DocumentMethod({ load })]
    const first = await verifyRecordOp({ opJWT, opKind: TEST_OP_KIND, methods })
    expect(first?.issuer).toBe(identity.id)
    expect(await verifyRecordOp({ opJWT, opKind: TEST_OP_KIND, methods })).toEqual(first)
    expect(load).toHaveBeenCalledTimes(1)
  })

  test('missing-document failure is not memoised', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const record = await signedRecord(identity, claim, new Uint8Array([1]))
    let stored: string | undefined
    const load = vi.fn(async () => stored)
    const methods = [createPeer4DocumentMethod({ load })]
    const verify = createRecordVerifier({ opKind: TEST_OP_KIND, methods })
    await expect(verify(record)).rejects.toSatisfy(isDIDDocumentMissingError)
    stored = identity.longForm
    expect((await verify(record))?.issuer).toBe(identity.id)
    expect(load).toHaveBeenCalledTimes(2)
  })

  test('verifyRecordOp returns null for a forged signature', async () => {
    const identity = await peerIdentity()
    const claim = await liveClaim(identity, new Uint8Array([1]))
    const { opJWT } = await signRecordOp({ identity, claim, opKind: TEST_OP_KIND })
    const parts = opJWT.split('.')
    const signature = fromB64U(decodeSignedToken(opJWT).signature)
    parts[2] = toB64U(signature.map((byte, index) => (index === 0 ? byte ^ 1 : byte)))
    expect(
      await verifyRecordOp({
        opJWT: parts.join('.'),
        opKind: TEST_OP_KIND,
        methods: [createPeer4DocumentMethod({ load: async () => identity.longForm })],
      }),
    ).toBeNull()
  })
})
