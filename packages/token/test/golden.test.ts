import { readFileSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { compositePublicKey, compositeSign, signatureAlgorithms } from '@kokuin/crypto'
import {
  checkGolden,
  type GoldenCase,
  type GoldenError,
  goldenError,
  writeGoldenJSON,
} from '@kokuin/test-utils'
import { ed25519 } from '@noble/curves/ed25519.js'
import { p256 } from '@noble/curves/nist.js'
import { canonicalStringify } from '@sozai/json'
import { expect, test } from 'vitest'

import { CODECS, getDID, getSignatureInfo, normalizeDID } from '../src/did.js'
import { TokenErrors } from '../src/error-registry.js'
import { createIdentity, createSigningIdentity } from '../src/identity.js'
import { decodeMultibase, encodeMultibase, multihashSHA256 } from '../src/multibase.js'
import {
  assertDocWithinMaxSize,
  type DIDDoc,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  validatePeer4LongForm,
} from '../src/peer4.js'
import { DEFAULT_MAX_DOC_SIZE } from '../src/peer4-limits.js'
import { createUnsignedToken, isVerifiedToken, signToken, verifyToken } from '../src/token.js'
import { stringifyToken } from '../src/utils.js'
import { multiKeyDocument, withMultiKeySet } from './multi-key-fixture.js'

const file = fileURLToPath(new URL('./golden/tokens.json', import.meta.url))
const seeds = ['01'.repeat(32), '02'.repeat(32)]
const scalar = `${'00'.repeat(31)}01`

async function tokenCases(): Promise<Array<GoldenCase>> {
  const cases: Array<GoldenCase> = []
  const unsupported = 'did:key:z1111'
  cases.push({
    name: 'did:key: unsupported signature codec',
    input: { did: unsupported },
    expected: await rejectionOf(() => getSignatureInfo(unsupported)),
  })
  const identities = seeds.map((seed) =>
    createSigningIdentity({ privateKey: Buffer.from(seed, 'hex') }),
  )
  for (const [index, signer] of identities.entries()) {
    const subject = identities[(index + 1) % identities.length]
    if (subject === undefined) throw new Error('Missing subject identity')
    const payload = {
      typ: 'note',
      sub: subject.id,
      nested: { z: [{ y: 2, a: 1 }], a: { z: false, a: 'first' } },
      iss: signer.id,
    }
    const header = { z: { z: 2, a: 1 }, a: 'first' }
    const signed = await signToken({
      signer,
      token: createUnsignedToken({ payload, header }),
    })
    const compact = stringifyToken(signed)
    const [headerPart, payloadPart, signature] = compact.split('.')
    if (headerPart === undefined || payloadPart === undefined || signature === undefined) {
      throw new Error('Missing compact token segment')
    }
    expect(Buffer.from(headerPart, 'base64url').toString('utf8')).toBe(
      '{"a":"first","alg":"EdDSA","typ":"JWT","z":{"a":1,"z":2}}',
    )
    expect(Buffer.from(payloadPart, 'base64url').toString('utf8')).toBe(
      `{"iss":"${signer.id}","nested":{"a":{"a":"first","z":false},"z":[{"a":1,"y":2}]},"sub":"${subject.id}","typ":"note"}`,
    )
    cases.push({
      name: `Ed25519 seed ${index + 1}: compact token`,
      input: {
        seed: seeds[index],
        subjectSeed: seeds[(index + 1) % seeds.length],
        header,
        payload,
      },
      expected: compact,
    })

    const verified = await verifyToken({ keyPurpose: 'write', token: compact })
    expect(isVerifiedToken(verified)).toBe(true)
    expect(verified.payload).toEqual(payload)
    cases.push({
      name: `Ed25519 seed ${index + 1}: verify compact token`,
      input: { token: compact },
      expected: {
        verified: isVerifiedToken(verified),
        publicKey: Buffer.from(verified.verifiedPublicKey).toString('hex'),
        payload: verified.payload,
      },
    })

    const receivedHeader = `{ "typ": "JWT", "alg": "EdDSA" }`
    const receivedPayload = JSON.stringify(payload, null, 2)
    const receivedData = `${Buffer.from(receivedHeader).toString('base64url')}.${Buffer.from(receivedPayload).toString('base64url')}`
    const receivedSignature = ed25519.sign(
      Buffer.from(receivedData),
      Buffer.from(seeds[index] as string, 'hex'),
    )
    const receivedToken = `${receivedData}.${Buffer.from(receivedSignature).toString('base64url')}`
    const receivedVerified = await verifyToken({ keyPurpose: 'write', token: receivedToken })
    expect(isVerifiedToken(receivedVerified)).toBe(true)
    expect(receivedVerified.payload).toEqual(payload)
    cases.push({
      name: `Ed25519 seed ${index + 1}: verify signed non-canonical JSON`,
      input: { token: receivedToken },
      expected: {
        verified: isVerifiedToken(receivedVerified),
        publicKey: Buffer.from(receivedVerified.verifiedPublicKey).toString('hex'),
        payload: receivedVerified.payload,
      },
    })

    const nonCanonicalPayload = JSON.stringify(payload)
    const tampered = `${headerPart}.${Buffer.from(nonCanonicalPayload).toString('base64url')}.${signature}`
    expect(JSON.parse(nonCanonicalPayload)).toEqual(
      JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8')),
    )
    expect(tampered).not.toBe(compact)
    let rejection: unknown
    try {
      await verifyToken({ keyPurpose: 'write', token: tampered })
    } catch (error) {
      rejection = goldenError(error)
    }
    expect(rejection).toEqual({ reason: 'INVALID_SIGNATURE', message: 'Invalid signature' })
    cases.push({
      name: `Ed25519 seed ${index + 1}: reject re-encoded payload`,
      input: { token: tampered },
      expected: rejection,
    })

    const [algorithm, publicKey] = getSignatureInfo(signer.id)
    expect(publicKey).toEqual(signer.publicKey)
    cases.push({
      name: `Ed25519 seed ${index + 1}: did:key`,
      input: { algorithm: 'EdDSA', seed: seeds[index] },
      expected: { did: signer.id, algorithm, publicKey: Buffer.from(publicKey).toString('hex') },
    })
  }

  const publicKey = p256.getPublicKey(Buffer.from(scalar, 'hex'), true)
  const did = getDID({ codec: CODECS.ES256, publicKey })
  const [algorithm, decodedPublicKey] = getSignatureInfo(did)
  expect(decodedPublicKey).toEqual(publicKey)
  cases.push({
    name: 'P-256: did:key',
    input: { algorithm: 'ES256', scalar },
    expected: { did, algorithm, publicKey: Buffer.from(publicKey).toString('hex') },
  })

  const signer = identities[0]
  if (signer === undefined) throw new Error('Missing document identity')
  const doc: DIDDoc = withMultiKeySet({
    authentication: ['#key-0'],
    verificationMethod: [
      { type: 'Multikey', publicKeyMultibase: signer.id.slice('did:key:'.length), id: '#key-0' },
    ],
    '@context': ['https://www.w3.org/ns/did/v1'],
  })
  const { longForm, shortForm } = encodePeer4(doc)
  expect(decodePeer4({ longForm })).toEqual({ longForm, shortForm, doc })
  cases.push({
    name: 'did:peer:4: fixed document',
    input: { seed: seeds[0], doc },
    expected: { longForm, shortForm },
  })
  cases.push(...(await peer4Cases(doc)))
  return cases
}

async function rejectionOf(run: () => unknown): Promise<GoldenError> {
  try {
    await run()
  } catch (error) {
    return goldenError(error)
  }
  throw new Error('Expected a rejection')
}

function signRaw(header: Record<string, unknown>, payload: Record<string, unknown>, seed: string) {
  const data = `${Buffer.from(canonicalStringify(header)).toString('base64url')}.${Buffer.from(canonicalStringify(payload)).toString('base64url')}`
  const signature = ed25519.sign(Buffer.from(data), Buffer.from(seed, 'hex'))
  return `${data}.${Buffer.from(signature).toString('base64url')}`
}

const p256Seed = '05'.repeat(32)

function signRawES256(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  secret: string,
) {
  const data = `${Buffer.from(canonicalStringify(header)).toString('base64url')}.${Buffer.from(canonicalStringify(payload)).toString('base64url')}`
  const signature = p256.sign(Buffer.from(data), Buffer.from(secret, 'hex'))
  return `${data}.${Buffer.from(signature).toString('base64url')}`
}

async function verifiedCase(
  name: string,
  input: { token: string; resolver?: Record<string, DIDDoc> },
): Promise<GoldenCase> {
  const docs = input.resolver
  const verified = await verifyToken({
    keyPurpose: 'write',
    token: input.token,
    resolver: docs === undefined ? undefined : (did) => docs[did],
  })
  expect(isVerifiedToken(verified)).toBe(true)
  return {
    name,
    input,
    expected: {
      verified: isVerifiedToken(verified),
      publicKey: Buffer.from(verified.verifiedPublicKey).toString('hex'),
      header: verified.header,
      payload: verified.payload,
    },
  }
}

async function rejectedCase(
  name: string,
  input: { token: string; resolver?: Record<string, DIDDoc> | 'fail' },
): Promise<GoldenCase> {
  const docs = input.resolver
  const expected = await rejectionOf(() =>
    verifyToken({
      keyPurpose: 'write',
      token: input.token,
      resolver:
        docs === undefined
          ? undefined
          : (did) => {
              if (docs === 'fail') throw new Error('Resolver failed')
              return docs[did]
            },
    }),
  )
  return { name, input, expected }
}

async function peer4Cases(otherDoc: DIDDoc): Promise<Array<GoldenCase>> {
  const cases: Array<GoldenCase> = []
  const sigSeed = '03'.repeat(32)
  const kemSeed = '04'.repeat(32)
  const identity = await createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'write', alg: 'EdDSA', privateKey: Buffer.from(sigSeed, 'hex') },
      { purpose: 'kem', alg: 'X-Wing', privateKey: Buffer.from(kemSeed, 'hex') },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
  })
  const { longForm, id: shortForm, doc } = identity
  expect(longForm).not.toBe(shortForm)

  const decoded = decodePeer4({ longForm })
  expect(decoded).toEqual({ longForm, shortForm, doc })
  cases.push({
    name: 'did:peer:4: long-form decode',
    input: { sigSeed, kemSeed, longForm },
    expected: { shortForm: decoded.shortForm, doc: decoded.doc },
  })
  cases.push({
    name: 'did:peer:4: short form of either form',
    input: { longForm, shortForm },
    expected: {
      fromLong: getPeer4ShortForm(longForm),
      fromShort: getPeer4ShortForm(shortForm),
      normalizedLong: normalizeDID(longForm),
      normalizedShort: normalizeDID(shortForm),
    },
  })
  cases.push({
    name: 'did:peer:4: short form is not decodable alone',
    input: { longForm: shortForm },
    expected: await rejectionOf(() => decodePeer4({ longForm: shortForm })),
  })
  const otherEncoded = encodePeer4(otherDoc).longForm.split(':').at(-1)
  const tampered = `${shortForm}:${otherEncoded}`
  cases.push({
    name: 'did:peer:4: reject long form whose doc does not match its hash',
    input: { longForm: tampered },
    expected: await rejectionOf(() => decodePeer4({ longForm: tampered })),
  })

  const docSize = Buffer.byteLength(canonicalStringify(doc))
  const tooSmall = await rejectionOf(() => decodePeer4({ longForm, maxDocSize: docSize - 1 }))
  expect(tooSmall.message).toBe(`did:peer:4 doc too large: ${docSize} > ${docSize - 1}`)
  cases.push({
    name: 'did:peer:4: reject doc over maxDocSize',
    input: { longForm, maxDocSize: docSize - 1 },
    expected: tooSmall,
  })
  const encodedTooLarge = await rejectionOf(() => decodePeer4({ longForm, maxDocSize: 16 }))
  expect(encodedTooLarge.message).toMatch(/^did:peer:4 encoded doc too large/)
  cases.push({
    name: 'did:peer:4: reject encoded doc over maxDocSize',
    input: { longForm, maxDocSize: 16 },
    expected: encodedTooLarge,
  })

  const payload = { typ: 'note', sub: 'did:example:subject' }
  const longSigned = await identity.signToken({ payload, embedLongForm: true })
  const longToken = stringifyToken(longSigned)
  cases.push(await verifiedCase('did:peer:4: verify long-form issuer token', { token: longToken }))

  const shortSigned = await identity.signToken({ payload, embedLongForm: false })
  const shortToken = stringifyToken(shortSigned)
  cases.push(
    await verifiedCase('did:peer:4: verify short-form issuer token through a resolver', {
      token: shortToken,
      resolver: { [shortForm]: doc },
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject short-form issuer without a resolver', {
      token: shortToken,
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject short-form issuer with a failing resolver', {
      token: shortToken,
      resolver: 'fail',
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject resolver doc with another hash', {
      token: shortToken,
      resolver: { [shortForm]: otherDoc },
    }),
  )

  const header = { typ: 'JWT', alg: 'EdDSA', kid: '#key-0' }
  const longPayload = { ...payload, iss: longForm }
  cases.push(
    await rejectedCase('did:peer:4: reject token signed by another key', {
      token: signRaw(header, longPayload, seeds[1] as string),
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject kid that is not an authentication method', {
      token: signRaw({ ...header, kid: '#key-1' }, longPayload, sigSeed),
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject unknown kid', {
      token: signRaw({ ...header, kid: '#key-9' }, longPayload, sigSeed),
    }),
  )

  const oversized: DIDDoc = { ...doc, service: 'x'.repeat(4096) }
  const oversizedRejection = await rejectionOf(() => assertDocWithinMaxSize(oversized))
  expect(oversizedRejection.message).toMatch(/^did:peer:4 resolver doc too large/)
  cases.push(
    await rejectedCase('did:peer:4: reject resolver doc over the size limit', {
      token: shortToken,
      resolver: { [shortForm]: oversized },
    }),
  )
  const crowded: DIDDoc = {
    ...doc,
    verificationMethod: Array.from(
      { length: Math.ceil(DEFAULT_MAX_DOC_SIZE / 40) + 1 },
      (_, index) => {
        return { id: `#k${index}`, type: 'Multikey', publicKeyMultibase: 'z' }
      },
    ),
  }
  const crowdedRejection = await rejectionOf(() => assertDocWithinMaxSize(crowded))
  expect(crowdedRejection.message).toMatch(/too many verification methods: 150 > 149$/)
  cases.push(
    await rejectedCase('did:peer:4: reject resolver doc with too many verification methods', {
      token: shortToken,
      resolver: { [shortForm]: crowded },
    }),
  )

  const largeDoc: DIDDoc = { ...doc, service: '' }
  largeDoc.service = 'x'.repeat(
    DEFAULT_MAX_DOC_SIZE - 1 - Buffer.byteLength(canonicalStringify(largeDoc)),
  )
  expect(Buffer.byteLength(canonicalStringify(largeDoc))).toBeLessThan(DEFAULT_MAX_DOC_SIZE)
  cases.push(
    await rejectedCase('did:peer:4: reject large resolver doc with another hash', {
      token: shortToken,
      resolver: { [shortForm]: largeDoc },
    }),
  )
  cases.push(
    await rejectedCase('did:peer:4: reject resolver doc failing the document schema', {
      token: shortToken,
      resolver: { [shortForm]: { ...doc, verificationMethod: [] } as unknown as DIDDoc },
    }),
  )

  const deepJSON = `{"verificationMethod":[{"id":"#k","type":"Multikey","publicKeyMultibase":"z"}],"x":${'['.repeat(200)}${']'.repeat(200)}}`
  const deepEncoded = encodeMultibase(new Uint8Array([0x80, 0x04, ...Buffer.from(deepJSON)]))
  const deepLongForm = `did:peer:4${encodeMultibase(multihashSHA256(Buffer.from(deepEncoded)))}:${deepEncoded}`
  cases.push({
    name: 'did:peer:4: reject long form nested past the JSON depth bound',
    input: { longForm: deepLongForm },
    expected: await rejectionOf(() => decodePeer4({ longForm: deepLongForm })),
  })

  const p256Secret = Buffer.from(p256Seed, 'hex')
  const p256Public = p256.getPublicKey(p256Secret, true)
  const p256DID = getDID({ codec: CODECS.ES256, publicKey: p256Public })
  cases.push(
    await verifiedCase('P-256: verify compact token', {
      token: signRawES256({ typ: 'JWT', alg: 'ES256' }, { typ: 'note', iss: p256DID }, p256Seed),
    }),
  )
  const p256Doc: DIDDoc = {
    verificationMethod: [
      {
        id: '#key-0',
        type: 'Multikey',
        publicKeyMultibase: encodeMultibase(new Uint8Array([...CODECS.ES256, ...p256Public])),
      },
    ],
    authentication: ['#key-0'],
  }
  const p256Peer = encodePeer4(p256Doc)
  cases.push(
    await rejectedCase('did:peer:4: reject ES256 authentication', {
      token: signRawES256(
        { typ: 'JWT', alg: 'ES256', kid: '#key-0' },
        { typ: 'note', iss: p256Peer.longForm },
        p256Seed,
      ),
    }),
  )
  cases.push(
    await rejectedCase('P-256: reject token signed by another key', {
      token: signRawES256(
        { typ: 'JWT', alg: 'ES256' },
        { typ: 'note', iss: p256DID },
        '06'.repeat(32),
      ),
    }),
  )

  cases.push(
    await rejectedCase('Ed25519 seed 1: reject payload without iss', {
      token: signRaw({ typ: 'JWT', alg: 'EdDSA' }, { typ: 'note' }, seeds[0] as string),
    }),
  )
  const keySeed = seeds[0] as string
  const keyDID = getDID({
    codec: CODECS.EdDSA,
    publicKey: ed25519.getPublicKey(Buffer.from(keySeed, 'hex')),
  })
  for (const { method, iss, seed } of [
    { method: 'did:key', iss: keyDID, seed: keySeed },
    { method: 'did:peer:4', iss: longForm, seed: sigSeed },
  ]) {
    for (const kid of [7, null]) {
      cases.push(
        await rejectedCase(`reject header kid ${kid}: ${method} issuer`, {
          token: signRaw({ typ: 'JWT', alg: 'EdDSA', kid }, { typ: 'note', iss }, seed),
        }),
      )
    }
  }
  for (const iss of [p256DID, p256Peer.longForm]) {
    cases.push(
      await rejectedCase(
        `reject header alg mismatch: ${iss === p256DID ? 'did:key' : 'did:peer:4'} issuer`,
        {
          token: signRawES256({ typ: 'JWT', alg: 'EdDSA', kid: '#key-0' }, { iss }, p256Seed),
        },
      ),
    )
  }
  const compositeSeed = new Uint8Array(64).fill(9)
  const compositeKey = compositePublicKey(compositeSeed)
  const descriptor = signatureAlgorithms.get('ML-DSA-65-Ed25519')
  if (descriptor === undefined) throw new Error('Missing composite algorithm')
  const encoded = encodeMultibase(new Uint8Array([...descriptor.multicodec, ...compositeKey]))
  const compositePeer = encodePeer4({
    verificationMethod: [{ id: '#key', type: 'Multikey', publicKeyMultibase: encoded }],
    authentication: ['#key'],
  })
  for (const iss of [`did:key:${encoded}`, compositePeer.longForm]) {
    const header = Buffer.from(
      JSON.stringify({ typ: 'JWT', alg: descriptor.name, kid: '#key' }),
    ).toString('base64url')
    const payload = Buffer.from(JSON.stringify({ iss })).toString('base64url')
    const data = `${header}.${payload}`
    const signature = compositeSign({ privateKey: compositeSeed, message: Buffer.from(data) })
    cases.push(
      await rejectedCase(
        `reject composite signing DID: ${iss.startsWith('did:key:') ? 'did:key' : 'did:peer:4'} issuer`,
        {
          token: `${data}.${Buffer.from(signature).toString('base64url')}`,
        },
      ),
    )
  }
  return cases
}

test('golden: compact tokens and DID encodings', async () => {
  checkGolden(file, await tokenCases())
})

test.skipIf(process.env.UPDATE_GOLDEN === '1')(
  'golden: verification does not write the vector file',
  async () => {
    const before = { content: readFileSync(file, 'utf8'), mtime: statSync(file).mtimeMs }
    checkGolden(file, await tokenCases())
    expect(readFileSync(file, 'utf8')).toBe(before.content)
    expect(statSync(file).mtimeMs).toBe(before.mtime)
  },
)

test('golden: maximum-size encodings', () => {
  const path = fileURLToPath(new URL('./golden/large-encodings.json', import.meta.url))
  const doc: DIDDoc = { ...multiKeyDocument(), label: '' }
  doc.label = 'x'.repeat(DEFAULT_MAX_DOC_SIZE - Buffer.byteLength(canonicalStringify(doc)))
  const bytes = new Uint8Array(DEFAULT_MAX_DOC_SIZE + 2).fill(255)
  const encoded = encodeMultibase(bytes)
  expect(decodeMultibase(encoded)).toEqual(bytes)
  assertDocWithinMaxSize(doc)
  const { longForm, shortForm } = encodePeer4(doc)
  expect(validatePeer4LongForm(longForm)).toEqual({ shortForm, doc })
  checkGolden(path, [
    {
      name: 'base58btc: maximum input',
      input: { byte: 255, length: DEFAULT_MAX_DOC_SIZE + 2 },
      expected: encoded,
    },
    { name: 'did:peer:4: maximum document', input: { doc }, expected: { longForm, shortForm } },
  ])
})

test('golden: error reasons', () => {
  const path = new URL('./golden/error-reasons.json', import.meta.url)
  const reasons = Object.fromEntries(
    Object.keys(TokenErrors.definitions).map((reason) => [
      reason,
      TokenErrors.params(reason as keyof typeof TokenErrors.definitions).code,
    ]),
  )
  if (process.env.UPDATE_GOLDEN === '1') writeGoldenJSON(path, reasons)
  expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(reasons)
})
