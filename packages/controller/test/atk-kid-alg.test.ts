import { compositeSign } from '@kokuin/crypto'
import { encodePublicKey, type MethodRegistry, verifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { authorityPath, deriveKeyPair } from '../src/derivation.js'
import {
  createInception,
  createReset,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '../src/events.js'
import { createControllerResolver } from '../src/resolver.js'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const b64uBytes = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url')

function signRaw(
  privateKey: Uint8Array,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): string {
  const data = `${b64u(header)}.${b64u(payload)}`
  return `${data}.${b64uBytes(compositeSign({ message: new TextEncoder().encode(data), privateKey }))}`
}

const seed = new Uint8Array(32).fill(9)
const otherSeed = new Uint8Array(32).fill(19)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const otherInception = await createInception({ seed: otherSeed, profile: 0 })
const otherDID = didFromInception(otherInception.event)

const k0 = deriveKeyPair({
  seed,
  path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
  alg: 'ML-DSA-65-Ed25519',
})
const k1 = deriveKeyPair({
  seed,
  path: authorityPath({ profile: 0, gen: 0, seq: 1 }),
  alg: 'ML-DSA-65-Ed25519',
})
const o0 = deriveKeyPair({
  seed: otherSeed,
  path: authorityPath({ profile: 0, gen: 0, seq: 0 }),
  alg: 'ML-DSA-65-Ed25519',
})

const rotated = await createRotate({
  seed,
  profile: 0,
  did,
  prior: inception.event,
  snapshot: { members: [], deny: [] },
})
const reset = await createReset({ seed, profile: 0, gen: 1 })

function registryFor(log: Array<SignedEvent>, otherLog: Array<SignedEvent> = [otherInception]) {
  const methods: MethodRegistry = [
    createControllerResolver({
      loadLog: async (asked) => {
        if (asked === did) return { chain: log, events: [] }
        if (asked === otherDID) return { chain: otherLog, events: [] }
        return undefined
      },
    }),
  ]
  return methods
}

const payload = { iss: did, sub: did, aud: 'did:key:zSomeone', act: 'write', res: 'doc/1' }

async function attempt(
  log: Array<SignedEvent>,
  header: Record<string, unknown>,
  privateKey = k0.privateKey,
): Promise<string> {
  try {
    await verifyToken({
      keyPurpose: 'authority',
      token: signRaw(privateKey, header, payload),
      methods: registryFor(log),
    })
    return 'ACCEPTED'
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
}

describe('ATTACK: kid selection through the real state resolver', () => {
  test('one mutation of the header kid at a time', async () => {
    const key0 = encodePublicKey({ publicKey: k0.publicKey, alg: 'ML-DSA-65-Ed25519' })
    const rows: Array<[string, Record<string, unknown>]> = [
      [
        'CONTROL: the key that signed, in fragment form',
        { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: keyTarget(key0) },
      ],
      ['no kid at all', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519' }],
      ['empty-string kid', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: '' }],
      ['a lone hash', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: '#' }],
      ['bare key, no fragment marker', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: key0 }],
      ['leading space', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: ` ${keyTarget(key0)}` }],
      ['trailing NUL', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: `${keyTarget(key0)}\0` }],
      [
        'case-flipped key',
        { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: keyTarget(key0.toUpperCase()) },
      ],
      [
        'the pre-committed next key, not yet published',
        {
          typ: 'JWT',
          alg: 'ML-DSA-65-Ed25519',
          kid: keyTarget(encodePublicKey({ publicKey: k1.publicKey, alg: 'ML-DSA-65-Ed25519' })),
        },
      ],
      [
        'a key from ANOTHER DID’s set',
        {
          typ: 'JWT',
          alg: 'ML-DSA-65-Ed25519',
          kid: keyTarget(encodePublicKey({ publicKey: o0.publicKey, alg: 'ML-DSA-65-Ed25519' })),
        },
      ],
      [
        'the profile’s own agreement key',
        {
          typ: 'JWT',
          alg: 'ML-DSA-65-Ed25519',
          kid: keyTarget(inception.event.ka[0] as string),
        },
      ],
      ['a did:peer:4-style fragment', { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: '#key-0' }],
    ]
    const results: Array<[string, string]> = []
    for (const [name, header] of rows) {
      results.push([name, await attempt([inception], header)])
    }
    const control = results[0]
    const absent = results[1]
    if (control === undefined || absent === undefined) {
      throw new Error('expected control and absent-kid rows')
    }
    expect(control[1], 'control').toBe('ACCEPTED')
    expect(absent[1], 'absent kid').toBe(`Controller ${did} requires kid`)
    for (const [name, outcome] of results.slice(2)) {
      expect(outcome, name).not.toBe('ACCEPTED')
    }
  })

  test('a key from an earlier position, and from a superseded generation', async () => {
    const key0 = encodePublicKey({ publicKey: k0.publicKey, alg: 'ML-DSA-65-Ed25519' })
    const key1 = encodePublicKey({ publicKey: k1.publicKey, alg: 'ML-DSA-65-Ed25519' })
    const rotatedLog = [inception, rotated]
    const resetLog = [inception, reset]

    const results = {
      'rotated log, head key': await attempt(
        rotatedLog,
        { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: keyTarget(key1) },
        k1.privateKey,
      ),
      'rotated log, superseded-but-same-generation key': await attempt(rotatedLog, {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
      }),
      'rotated log, old key with NO kid': await attempt(rotatedLog, {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
      }),
      'reset log, key from the previous generation': await attempt(resetLog, {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
      }),
    }
    expect(results['rotated log, head key']).toBe('ACCEPTED')
    expect(results['reset log, key from the previous generation']).not.toBe('ACCEPTED')
  })
})

describe('ATTACK: algorithm, typ and signature layer', () => {
  test('header mutations, each re-signed with the real key', async () => {
    const key0 = encodePublicKey({ publicKey: k0.publicKey, alg: 'ML-DSA-65-Ed25519' })
    const results = {
      'CONTROL: untouched': await attempt([inception], {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
      }),
      'alg none (signature present)': await attempt([inception], {
        typ: 'JWT',
        alg: 'none',
        kid: keyTarget(key0),
      }),
      'alg ES256, composite signature': await attempt([inception], {
        typ: 'JWT',
        alg: 'ES256',
        kid: keyTarget(key0),
      }),
      'composite algorithm lowercased': await attempt([inception], {
        typ: 'JWT',
        alg: 'ml-dsa-65-ed25519',
        kid: keyTarget(key0),
      }),
      'typ JWS': await attempt([inception], {
        typ: 'JWS',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
      }),
      'typ absent': await attempt([inception], { alg: 'ML-DSA-65-Ed25519', kid: keyTarget(key0) }),
      'header iss claiming another DID': await attempt([inception], {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
        iss: otherDID,
      }),
      'smuggled header act/res': await attempt([inception], {
        typ: 'JWT',
        alg: 'ML-DSA-65-Ed25519',
        kid: keyTarget(key0),
        act: 'revoke',
        res: '*',
      }),
    }
    expect(results['CONTROL: untouched']).toBe('ACCEPTED')
    expect(results['alg none (signature present)']).not.toBe('ACCEPTED')
    expect(results['alg ES256, composite signature']).toMatch(/header algorithm does not match/)
    expect(results['composite algorithm lowercased']).not.toBe('ACCEPTED')
    expect(results['typ JWS']).not.toBe('ACCEPTED')
  })

  test('a signer with the WRONG key, and Ed25519 S-malleability', async () => {
    const key0 = encodePublicKey({ publicKey: k0.publicKey, alg: 'ML-DSA-65-Ed25519' })
    const header = { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: keyTarget(key0) }

    const wrongKey = await attempt([inception], header, o0.privateKey)

    const data = `${b64u(header)}.${b64u(payload)}`
    const sig = compositeSign({
      message: new TextEncoder().encode(data),
      privateKey: k0.privateKey,
    })
    const L = 2n ** 252n + 27742317777372353535851937790883648493n
    const scalarOffset = sig.length - 32
    let s = 0n
    for (let i = 31; i >= 0; i--) {
      const byte = sig[scalarOffset + i]
      if (byte === undefined) {
        throw new Error(`expected signature byte at ${scalarOffset + i}`)
      }
      s = (s << 8n) | BigInt(byte)
    }
    const malleable = new Uint8Array(sig)
    let sPrime = s + L
    for (let i = 0; i < 32; i++) {
      malleable[scalarOffset + i] = Number(sPrime & 0xffn)
      sPrime >>= 8n
    }
    expect(sPrime).toBe(0n)

    const methods = registryFor([inception])
    let malleableResult: string
    try {
      await verifyToken({
        keyPurpose: 'authority',
        token: `${data}.${b64uBytes(malleable)}`,
        methods,
      })
      malleableResult = 'ACCEPTED'
    } catch (error) {
      malleableResult = error instanceof Error ? error.message : String(error)
    }
    await verifyToken({ keyPurpose: 'authority', token: `${data}.${b64uBytes(sig)}`, methods })

    expect(wrongKey).not.toBe('ACCEPTED')
    expect(malleableResult, 'S+L malleability').not.toBe('ACCEPTED')
  })
})
