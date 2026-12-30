import { signatureAlgorithms } from '@kokuin/crypto'
import {
  assertPeer4DID,
  CODECS,
  createIdentity,
  createUnsignedToken,
  decodePeer4,
  encodeMultibase,
  encodePeer4,
  getAgreementKey,
  getDID,
  getPeer4ShortForm,
  getVerifier,
  IssuerKeyNotFoundError,
  isDIDDocumentMissingError,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  multihashSHA256,
  readDIDKey,
  resolveIssuer,
  resolveKidOrAuth,
  type SignedPayload,
  type SignedToken,
  stringifyToken,
  type Token,
  TokenErrors,
  validateMultiKeyDocument,
  verifyToken,
} from '@kokuin/token'
import { b64uFromJSON } from '@sozai/json'
import { ValidationError } from '@sozai/schema'
import { expect, test } from 'vitest'

import { assertAudienceNotRevoked } from '../src/audience.js'
import {
  assertCapabilityLifetimePolicy,
  assertValidPattern,
  checkCapability,
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  DENY_SET_UNAVAILABLE,
  type RevocationRecord,
} from '../src/index.js'
import { authorityIdentity } from './authority-fixture.js'
import { multiKeyDocument } from './multi-key-fixture.js'

function wasPermanent(error: unknown): boolean {
  if (isDIDDocumentMissingError(error)) return false
  if (isIssuerKeyNotFoundError(error)) return true
  if (isUnresolvableIssuerError(error)) return error.cause == null
  if (error instanceof ValidationError) return true
  if (!(error instanceof Error)) return false
  if (error instanceof SyntaxError) return true
  if (error.message.startsWith(DENY_SET_UNAVAILABLE)) return false
  return (
    error.message.startsWith('Invalid capability:') ||
    error.message.startsWith('Invalid payload:') ||
    error.message.startsWith('Invalid token:') ||
    error.message.startsWith('Invalid token format:') ||
    error.message.startsWith('Invalid pattern:') ||
    error.message.startsWith('Invalid did:peer:4') ||
    error.message.startsWith('KidNotFound:') ||
    error.message.startsWith('resolveIssuer:') ||
    error.message.startsWith('Token revoked:') ||
    error.message === 'Invalid signature' ||
    error.message === 'Token expired' ||
    error.message === 'Token not yet valid' ||
    error.message === 'Invalid token header type' ||
    error.message === 'Missing signature for token with signed header' ||
    error.message === 'Unsupported token' ||
    error.message === 'Unsupported signature algorithm' ||
    error.message === 'Invalid DID format' ||
    error.message.startsWith('Invalid DID format:') ||
    error.message === 'Unsupported DID signature codec' ||
    error.message === 'Invalid public key size'
  )
}

const iss = 'did:example:a'
const shortForm = 'did:peer:4z1'
const offline = new Error('offline')
const method = {
  method: 'example',
  async resolve() {
    throw new IssuerKeyNotFoundError({ message: 'Missing issuer key' })
  },
  async resolveDenySet() {
    return new Set(['#key-0'])
  },
}
const doc = multiKeyDocument()
const identity = await createIdentity({
  didMethod: 'peer:4',
  keys: [
    { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(1) },
    { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(9) },
    {
      purpose: 'authority',
      alg: 'ML-DSA-65-Ed25519',
      privateKey: Uint8Array.from({ length: 64 }, (_, i) => i),
    },
  ],
})
const signer = authorityIdentity({ privateKey: new Uint8Array(32).fill(5) })
const permission = { act: 'read', res: 'notes' }
const jti = 'revoked'
const grant = await signer.signToken({ payload: { ...permission, sub: signer.id, aud: iss, jti } })
const backend = createMemoryRevocationBackend()
await backend.add(await createRevocationRecord({ signer, jti }))
const invalidRecord = (await signer.signToken({ payload: { jti, iat: 1 } })) as RevocationRecord
const checker = createRevocationChecker({ backend })

function peer(encoded: string) {
  const hash = encodeMultibase(multihashSHA256(new TextEncoder().encode(encoded)))
  return `did:peer:4${hash}:${encoded}`
}

function check(payload: SignedPayload) {
  return checkCapability({ permission, payload, atTime: 2 })
}

function unsigned(payload: { nbf?: number; exp?: number }) {
  return verifyToken({
    token: createUnsignedToken({ payload }),
    keyPurpose: 'write',
    allowUnsigned: true,
    atTime: 2,
  })
}

function raw(alg: string) {
  return `${b64uFromJSON({ typ: 'JWT', alg })}.e30.AA`
}

function verify(token: Token | string) {
  return verifyToken({ token, keyPurpose: 'write' })
}

async function failure(run: () => unknown) {
  try {
    await run()
  } catch (error) {
    if (error instanceof Error) return error
    throw error
  }
  throw new Error('Expected failure')
}

test.each([
  {
    code: 'KK02',
    reason: 'INVALID_TOKEN',
    message: 'Invalid token: audience "did:example:a" not accepted',
    run: () => verifyToken({ token: grant, keyPurpose: 'authority', audience: 'did:example:b' }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_TOKEN',
    message: 'Invalid token: audience missing not accepted',
    run: () => verifyToken({ token: invalidRecord, keyPurpose: 'authority', audience: iss }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'TOKEN_EXPIRED',
    message: 'Token expired',
    run: () => unsigned({ exp: 1 }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'TOKEN_NOT_YET_VALID',
    message: 'Token not yet valid',
    run: () => unsigned({ nbf: 3 }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_TOKEN',
    message: 'Invalid token format: expected 3 parts separated by dots',
    run: () => verify('broken'),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_TOKEN',
    message: 'Invalid token header type',
    run: () => verify('e30.e30.AA'),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_TOKEN',
    message: 'Invalid token: unsigned tokens rejected, pass allowUnsigned to accept',
    run: () => verify(createUnsignedToken({ payload: {} })),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_PAYLOAD',
    message: 'Invalid payload: no subject',
    run: () => check({ iss }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_SIGNATURE',
    message: 'Invalid signature',
    run: () =>
      verifyToken({
        keyPurpose: 'authority',
        token: grant,
        verifiers: { 'ML-DSA-65-Ed25519': () => false },
      }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'UNSUPPORTED_TOKEN',
    message: 'Unsupported token',
    run: () =>
      verify({ ...grant, header: { ...grant.header, typ: 'other' } } as unknown as SignedToken),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'UNSUPPORTED_ALGORITHM',
    message: 'Unsupported signature algorithm',
    run: () => verify(raw('unknown')),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Invalid DID format',
    run: () => readDIDKey({ did: iss }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Invalid DID format: key too large',
    run: () => readDIDKey({ did: `did:key:z${'1'.repeat(5000)}` }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Unsupported DID signature codec',
    run: () => readDIDKey({ did: 'did:key:z1' }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Invalid public key size',
    run: () => readDIDKey({ did: getDID({ codec: CODECS.EdDSA, publicKey: new Uint8Array(1) }) }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Invalid did:peer:4 identifier',
    run: () => getPeer4ShortForm(iss),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_DID',
    message: 'Invalid did:peer:4 DID',
    run: () => assertPeer4DID(iss),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'KEY_NOT_FOUND',
    message: 'KidNotFound: #other',
    run: () => resolveKidOrAuth(doc, { keyPurpose: 'write', kid: '#other' }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'KEY_RELATIONSHIP_MISMATCH',
    message: 'resolveIssuer: kid #key-2 is not an authentication method',
    run: () => resolveKidOrAuth(doc, { keyPurpose: 'write', kid: '#key-2' }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'ISSUER_KEY_NOT_FOUND',
    message: 'Missing issuer key',
    run: () => resolveIssuer({ iss, keyPurpose: 'write', methods: [method] }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'ISSUER_UNRESOLVABLE',
    message: 'Unknown DID: did:example:a',
    run: () => resolveIssuer({ iss, keyPurpose: 'write' }),
    permanent: true,
  },
  {
    code: 'KK08',
    reason: 'ISSUER_RESOLUTION_FAILED',
    message: 'Unknown DID: did:peer:4z1',
    run: () =>
      resolveIssuer({
        iss: shortForm,
        keyPurpose: 'write',
        resolver: async () => {
          throw offline
        },
      }),
    permanent: false,
  },
  {
    code: 'KK06',
    reason: 'DID_DOCUMENT_MISSING',
    message: 'DID document missing: did:peer:4z1',
    run: () =>
      resolveIssuer({ iss: shortForm, keyPurpose: 'write', resolver: async () => undefined }),
    permanent: false,
  },
  {
    code: 'KK05',
    reason: 'KEM_KEY_NOT_HELD',
    message: 'Unknown KEM key',
    run: () =>
      identity.decapsulate({ enc: new Uint8Array(1120), key: getAgreementKey(doc).encoded }),
    permanent: false,
  },
  {
    code: 'KK02',
    reason: 'INVALID_CAPABILITY',
    message: 'Invalid capability: permission not granted',
    run: () => check({ iss, sub: iss, act: 'write', res: 'notes' }),
    permanent: true,
  },
  {
    code: 'KK08',
    reason: 'DENY_SET_UNAVAILABLE',
    message:
      'Invalid capability: no resolver for the subject, so its deny set cannot be checked: did:example:a',
    run: () => check({ iss, sub: iss, aud: shortForm }),
    permanent: false,
  },
  {
    code: 'KK02',
    reason: 'CAPABILITY_EXPIRED',
    message: 'Invalid token: expired',
    run: () => check({ iss, sub: iss, exp: 1 }),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'INVALID_PATTERN',
    message: 'Invalid pattern: empty string',
    run: () => assertValidPattern(''),
    permanent: true,
  },
  {
    code: 'KK02',
    reason: 'TOKEN_REVOKED',
    message: 'Token revoked: revoked',
    run: () => checker({ token: grant, raw: stringifyToken(grant) }),
    permanent: true,
  },
  {
    message: 'Controller has no write key',
    run: () => resolveIssuer({ iss: 'did:kokuin:a', keyPurpose: 'write' }),
    permanent: false,
  },
  {
    message: 'Authority payload requires a did:peer:4 or controller issuer',
    run: () => resolveIssuer({ iss: 'did:key:z1', keyPurpose: 'authority' }),
    permanent: false,
  },
  {
    message: 'Authority payload requires a composite signature',
    run: () => getVerifier({ keyPurpose: 'authority', algorithm: 'EdDSA' }),
    permanent: false,
  },
  {
    message: 'Write payload requires a classical signature',
    run: () => getVerifier({ keyPurpose: 'write', algorithm: 'ML-DSA-65-Ed25519' }),
    permanent: false,
  },
  {
    message: 'Unsupported verification method codec',
    run: () =>
      resolveKidOrAuth(doc, {
        keyPurpose: 'write',
        algorithms: { ...signatureAlgorithms, splitMulticodec: () => null },
      }),
    permanent: false,
  },
  {
    message: 'Invalid verification method: key too large',
    run: () =>
      resolveKidOrAuth(doc, {
        keyPurpose: 'write',
        algorithms: { ...signatureAlgorithms, maxEncodedKey: 1 },
      }),
    permanent: false,
  },
  {
    message: 'did:peer:4 resolver doc has too many verification methods: 150 > 149',
    run: () =>
      encodePeer4({
        ...doc,
        verificationMethod: Array.from({ length: 50 }, () => doc.verificationMethod).flat(),
      }),
    permanent: false,
  },
  {
    message: 'did:peer:4 resolver doc too large: 10719 > 5952',
    run: () => encodePeer4({ ...doc, label: 'x'.repeat(5952) }),
    permanent: false,
  },
  {
    message: 'did:peer:4 hash too large',
    run: () => decodePeer4({ longForm: `did:peer:4z${'1'.repeat(70)}:z1` }),
    permanent: false,
  },
  {
    message: 'did:peer:4 hash mismatch',
    run: () => decodePeer4({ longForm: 'did:peer:4z1:z1' }),
    permanent: false,
  },
  {
    message: 'did:peer:4 doc missing JSON multicodec prefix',
    run: () => decodePeer4({ longForm: peer('z111') }),
    permanent: false,
  },
  {
    message: 'did:peer:4 doc failed schema validation',
    run: () => decodePeer4({ longForm: peer(encodeMultibase(new Uint8Array([128, 4, 123, 125]))) }),
    permanent: false,
  },
  {
    message: 'CapabilityError.PolicyViolation: capabilities must set exp',
    run: () => assertCapabilityLifetimePolicy({ payload: {} }),
    permanent: false,
  },
  {
    message: 'CapabilityError.PolicyViolation: capability lifetime exceeds 2s',
    run: () =>
      assertCapabilityLifetimePolicy({ payload: { exp: 4 }, now: 1, maxLifetimeSeconds: 2 }),
    permanent: false,
  },
  { message: 'Invalid revocation record', run: () => backend.add(invalidRecord), permanent: false },
  {
    message: 'DIDResolver: short form/doc hash mismatch',
    run: () =>
      assertAudienceNotRevoked(
        { sub: iss, aud: shortForm },
        { methods: [method], resolver: async () => doc },
      ),
    permanent: false,
  },
  {
    message: 'did:peer:4 encoded doc too large: 13 > 11',
    run: () => decodePeer4({ longForm: 'did:peer:4z1:z111111111111', maxDocSize: 0 }),
    permanent: false,
  },
  {
    message: 'did:peer:4 doc too large: 2 > 1',
    run: () =>
      decodePeer4({
        longForm: peer(encodeMultibase(new Uint8Array([128, 4, 123, 125]))),
        maxDocSize: 1,
      }),
    permanent: false,
  },
  {
    message: 'Expected did:peer:4 long form, got short form',
    run: () => decodePeer4({ longForm: shortForm }),
    permanent: false,
  },
])('$message', async (row) => {
  const error = await failure(row.run)
  expect(error.message).toBe(row.message)
  expect(wasPermanent(error)).toBe(row.permanent)
  if (row.reason === 'TOKEN_REVOKED') expect(error).toMatchObject({ data: { jti } })
  if (row.reason) {
    expect(error).toMatchObject({
      code: row.code,
      reason: row.reason,
      data: { reason: row.reason },
    })
  } else {
    expect(error).not.toHaveProperty('code')
  }
  expect(TokenErrors.hasCategory(error, 'invalid')).toBe(wasPermanent(error))
})

test('invalid claims and malformed JSON are refused for good', async () => {
  const invalid = await failure(() => verify(raw('EdDSA')))
  const syntax = await failure(() => verify('ew.e30.AA'))
  expect(invalid).toBeInstanceOf(ValidationError)
  expect(invalid).not.toHaveProperty('code')
  expect(TokenErrors.isDirect(syntax, 'INVALID_TOKEN')).toBe(true)
  for (const error of [invalid, syntax]) expect(wasPermanent(error)).toBe(true)
})

test('a malformed document is refused for good', async () => {
  const error = await failure(() => {
    return validateMultiKeyDocument({
      ...doc,
      verificationMethod: doc.verificationMethod.slice(1),
    })
  })
  expect(error).toMatchObject({
    code: 'KK02',
    message: 'method-count',
    data: { reason: 'MALFORMED_DOCUMENT', detail: 'method-count' },
  })
  expect(TokenErrors.hasCategory(error, 'invalid')).toBe(true)
})

test('Invalid token data changes from retryable to invalid', () => {
  const message = 'Invalid token data'
  const error = TokenErrors.create('INVALID_TOKEN', { message })
  expect(error.message).toBe(message)
  expect(wasPermanent(error)).toBe(false)
  expect(TokenErrors.hasCategory(error, 'invalid')).toBe(true)
})
