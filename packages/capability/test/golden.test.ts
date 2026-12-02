import { readFileSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  type ControllerLog,
  createAdd,
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRemove,
  createRenew,
  createReset,
  createRevoke,
  createRotate,
  didFromInception,
  digestOf,
  type EpochEvent,
  type EpochSigner,
  encodeKey,
  foldLog,
  type KeyState,
  keyTarget,
  type SignedEvent,
  snapshotOf,
} from '@kokuin/controller'
import { HDKeyStore } from '@kokuin/deterministic'
import { checkGolden, type GoldenCase } from '@kokuin/test-utils'
import {
  CODECS,
  createIdentity,
  createInMemoryDIDCache,
  createSigningIdentity,
  createSigningIdentityForDID,
  type DIDCache,
  type DIDDoc,
  type DIDMethodResolver,
  type DIDResolver,
  type DIDString,
  decodePeer4,
  decodeSignedToken,
  encodePeer4,
  getDID,
  getPeer4ShortForm,
  type MethodRegistry,
  type MultiKeyIdentity,
  normalizeDID,
  type SignedPayload,
  type SigningIdentity,
  stringifyToken,
} from '@kokuin/token'
import { expect, test } from 'vitest'

import {
  assertValidPattern,
  type CapabilityPayload,
  checkCapability,
  checkDelegationChain,
  createRevocationChecker,
  createRevocationRecord,
  type DelegationChainOptions,
  hasPermission,
  isMatch,
  type Permission,
  type RevocationBackend,
  type RevocationClaims,
} from '../src/index.js'

// Golden vectors for the Rust port of `@kokuin/capability`. Every identity comes from a fixed seed
// (`did:key` from `fill(n)`, management devices from a `@kokuin/deterministic` HD key store,
// `did:kokuin` logs from the controller builders) and every check runs at a fixed `atTime`, so the
// file is byte-stable. Each case names its `kind`, the function the Rust runner calls with `input`.
//
// Resolution inputs, shared by the chain kinds and `revocationCheck`:
// - `controllerLogs`: absent means no method registry at all. Present, it is the only registry: one
//   stateless `did:kokuin` resolver (no log history) answering each DID from this map, an unknown DID
//   being one the map does not hold. One frozen view serves the whole check.
// - `stripMethods`: absent means the frozen view as it is. Present, the view without the listed
//   methods (`resolveMember`, `resolveDenySet`), as a wrapper such as a root-only resolver leaves it.
// - `cache`: absent means no DID cache. Present, a fresh in-memory cache seeded with the document of
//   each `did:peer:4` long form listed.
// - `peerResolver`: absent means no resolver. Present, a `did:peer:4` resolver answering each DID key
//   with the document of the long form it maps to, and nothing for any other DID.
// - `revocations`: absent means no revocation hook. Present, `createRevocationChecker` over the same
//   registry, cache and resolver, with a backend answering `{ jti, issuer }` with the record filed
//   under exactly that pair. `revocationFault` makes that backend throw
//   `Error('revocation backend unavailable')` instead.

const file = fileURLToPath(new URL('./golden/capability.json', import.meta.url))
const T = 1_800_000_000
const HOUR = 3600
const PERMISSION: Permission = { act: 'write', res: 'doc/1' }

type Json = unknown
type Fields = Record<string, unknown>
type Case = { name: string; input: Fields }
type Revocation = { jti: string; issuer: string; record: string }
type StrippedMethod = 'resolveMember' | 'resolveDenySet'
type Resolution = {
  controllerLogs?: Record<string, ControllerLog>
  stripMethods?: Array<StrippedMethod>
  cache?: Array<string>
  peerResolver?: Record<string, string>
  revocations?: Array<Revocation>
  revocationFault?: boolean
}
type ChainOptions = Resolution & {
  atTime: number
  maxDepth?: number
  maxMemberGrantLifetime?: number
}
type Input =
  | { kind: 'hasPermission'; expected: Permission; granted: Permission }
  | { kind: 'isMatch'; expected: string; actual: string }
  | { kind: 'assertValidPattern'; pattern: string | Array<string> }
  | (ChainOptions & { kind: 'checkCapability'; permission: Permission; payload: SignedPayload })
  | (ChainOptions & {
      kind: 'checkDelegationChain'
      payload: CapabilityPayload
      capabilities: Array<string>
    })
  | (Resolution & { kind: 'revocationCheck'; token: string })

function json<T>(value: unknown): T {
  return JSON.parse(JSON.stringify(value))
}

function errorOf(error: unknown): Json {
  if (!(error instanceof Error)) throw error
  return { error: error.name, message: error.message }
}

// ── The runner: what the Rust side mirrors ──────────────────────────────────────────────────────

type Resolved = { methods?: MethodRegistry; cache?: DIDCache; resolver?: DIDResolver }

function stripped(params: {
  resolver: DIDMethodResolver
  methods: Array<StrippedMethod>
}): DIDMethodResolver {
  const { resolveMember, resolveDenySet, ...kept } = params.resolver
  return {
    ...kept,
    ...(resolveMember == null || params.methods.includes('resolveMember') ? {} : { resolveMember }),
    ...(resolveDenySet == null || params.methods.includes('resolveDenySet')
      ? {}
      : { resolveDenySet }),
  }
}

async function resolutionOf(input: Resolution): Promise<Resolved> {
  const resolved: Resolved = {}
  const logs = input.controllerLogs
  if (logs != null) {
    const live = createControllerResolver({ loadLog: async (did) => logs[did] })
    resolved.methods = [stripped({ resolver: live.frozen(), methods: input.stripMethods ?? [] })]
  }
  if (input.cache != null) {
    const cache = createInMemoryDIDCache()
    for (const longForm of input.cache) {
      await cache.set({
        shortForm: getPeer4ShortForm(longForm),
        doc: decodePeer4({ longForm }).doc,
      })
    }
    resolved.cache = cache
  }
  const answers = input.peerResolver
  if (answers != null) {
    resolved.resolver = (did: string): DIDDoc | undefined => {
      const longForm = answers[did]
      return longForm == null ? undefined : decodePeer4({ longForm }).doc
    }
  }
  return resolved
}

function backendOf(input: Resolution): RevocationBackend {
  const entries = [...(input.revocations ?? [])]
  return {
    async add(record) {
      entries.push({
        jti: record.payload.jti,
        issuer: normalizeDID(record.payload.iss),
        record: stringifyToken(record),
      })
    },
    async get({ jti, issuer }) {
      if (input.revocationFault === true) {
        throw new Error('revocation backend unavailable')
      }
      const entry = entries.find((candidate) => {
        return candidate.jti === jti && candidate.issuer === issuer
      })
      return entry == null ? undefined : decodeSignedToken<RevocationClaims>(entry.record)
    },
  }
}

async function chainOptionsOf(input: ChainOptions): Promise<DelegationChainOptions> {
  const resolved = await resolutionOf(input)
  const options: DelegationChainOptions = { ...resolved, atTime: input.atTime }
  if (input.maxDepth != null) {
    options.maxDepth = input.maxDepth
  }
  if (input.maxMemberGrantLifetime != null) {
    options.maxMemberGrantLifetime = input.maxMemberGrantLifetime
  }
  if (input.revocations != null) {
    options.verifyToken = createRevocationChecker({ backend: backendOf(input), ...resolved })
  }
  return options
}

async function run(input: Input): Promise<Json> {
  try {
    switch (input.kind) {
      case 'hasPermission':
        return { ok: hasPermission({ expected: input.expected, granted: input.granted }) }
      case 'isMatch':
        return { ok: isMatch({ expected: input.expected, actual: input.actual }) }
      case 'assertValidPattern':
        assertValidPattern(input.pattern)
        return { ok: true }
      case 'checkCapability':
        await checkCapability({
          permission: input.permission,
          payload: input.payload,
          ...(await chainOptionsOf(input)),
        })
        return { ok: true }
      case 'checkDelegationChain':
        await checkDelegationChain({
          payload: input.payload,
          capabilities: input.capabilities,
          ...(await chainOptionsOf(input)),
        })
        return { ok: true }
      case 'revocationCheck': {
        const resolved = await resolutionOf(input)
        const checker = createRevocationChecker({ backend: backendOf(input), ...resolved })
        await checker({
          token: decodeSignedToken<CapabilityPayload>(input.token),
          raw: input.token,
        })
        return { ok: true }
      }
    }
  } catch (error) {
    return errorOf(error)
  }
}

// ── Case builders ───────────────────────────────────────────────────────────────────────────────

/** A 32-byte key of one repeated byte; refuses values `fill` would silently wrap. */
function filled(byte: number): Uint8Array {
  if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
    throw new Error(`not a byte: ${byte}`)
  }
  return new Uint8Array(32).fill(byte)
}

function key(byte: number): SigningIdentity {
  return createSigningIdentity({ privateKey: filled(byte) })
}

async function peer4(byte: number): Promise<MultiKeyIdentity> {
  return await createIdentity({
    keys: [{ purpose: 'sig', alg: 'EdDSA', privateKey: filled(byte) }],
    didMethod: 'peer:4',
  })
}

/** Sign `payload` as `signer`, dropping every claim set to `undefined`. */
async function jwt(signer: SigningIdentity, payload: Fields, header?: Fields): Promise<string> {
  const defined = Object.fromEntries(Object.entries(payload).filter(([, v]) => v !== undefined))
  return stringifyToken(await signer.signToken({ payload: defined, header }))
}

function payloadOf(token: string): Fields {
  return decodeSignedToken(token).payload
}

function b64(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

/** `token` with its signature replaced. */
function resigned(token: string, signature: string): string {
  const [header, payload] = token.split('.')
  return `${header}.${payload}.${signature}`
}

function logsOf(did: string, chain: Array<SignedEvent>, events: Array<Json> = []): Fields {
  return { [did]: { chain, events } }
}

async function revocation(signer: SigningIdentity, jti: string): Promise<string> {
  return stringifyToken(await createRevocationRecord({ signer, jti, atTime: T }))
}

/** File `record` under `jti` and the normalised `issuer`, as the checker asks for it. */
function filed(record: string, jti: string, issuer: string): Revocation {
  return { jti, issuer: normalizeDID(issuer), record }
}

function capCase(
  name: string,
  payload: Fields,
  options: Fields = {},
  permission = PERMISSION,
): Case {
  return { name, input: { kind: 'checkCapability', permission, payload, atTime: T, ...options } }
}

function chainCase(
  name: string,
  payload: Fields,
  capabilities: Array<string>,
  options: Fields = {},
): Case {
  return {
    name,
    input: { kind: 'checkDelegationChain', payload, capabilities, atTime: T, ...options },
  }
}

function revocationCase(
  name: string,
  token: string,
  revocations: Array<Revocation>,
  options: Fields = {},
): Case {
  return { name, input: { kind: 'revocationCheck', token, revocations, ...options } }
}

/** `cap` may hold non-strings: a received payload is untyped. */
function invocation(holder: string, sub: string, cap: Array<unknown>): Fields {
  return { iss: holder, sub, cap }
}

/** `token` decoded to an object: token-shaped, but not a compact token string. */
function tokenObject(token: string): Fields {
  return json(decodeSignedToken(token))
}

async function headOf(did: string, log: ControllerLog): Promise<KeyState> {
  const result = await foldLog({ did, input: log })
  if (!result.ok) {
    throw new Error(`fixture does not fold: ${result.reason}`)
  }
  return result.head
}

function peerDID(publicKeyMultibase: string): DIDString {
  const doc: DIDDoc = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
    authentication: ['#key-0'],
  }
  return encodePeer4(doc).longForm
}

function asPeerDID(value: string): DIDString {
  const prefix = 'did:peer:'
  if (!value.startsWith(prefix)) {
    throw new Error(`not a did:peer DID: ${value}`)
  }
  return `did:peer:${value.slice(prefix.length)}`
}

// ── pattern ─────────────────────────────────────────────────────────────────────────────────────

function permissionCase(name: string, expected: Permission, granted: Permission): Case {
  return { name, input: { kind: 'hasPermission', expected, granted } }
}

function patternCase(name: string, pattern: string | Array<string>): Case {
  return { name, input: { kind: 'assertValidPattern', pattern } }
}

function patternCases(): Array<Case> {
  const cases: Array<Case> = [
    permissionCase(
      'pattern: exact match',
      { act: 'read', res: 'doc/1' },
      { act: 'read', res: 'doc/1' },
    ),
    permissionCase(
      'pattern: exact mismatch',
      { act: 'read', res: 'doc/1' },
      { act: 'read', res: 'doc/2' },
    ),
    permissionCase('pattern: *', { act: 'read', res: 'doc/1' }, { act: '*', res: '*' }),
    permissionCase(
      'pattern: prefix wildcard',
      { act: 'read', res: 'doc/a/b' },
      { act: 'read', res: 'doc/*' },
    ),
    permissionCase(
      'pattern: prefix wildcard on a sibling',
      { act: 'read', res: 'other/1' },
      { act: 'read', res: 'doc/*' },
    ),
    permissionCase(
      'pattern: prefix wildcard on its own prefix',
      { act: 'read', res: 'doc' },
      { act: 'read', res: 'doc/*' },
    ),
    permissionCase(
      'pattern: string act',
      { act: 'write', res: 'doc/1' },
      { act: 'read', res: 'doc/1' },
    ),
    permissionCase(
      'pattern: array act granted, any entry',
      { act: 'write', res: 'doc/1' },
      { act: ['read', 'write'], res: 'doc/1' },
    ),
    permissionCase(
      'pattern: array act expected, every entry',
      { act: ['read', 'write'], res: 'doc/1' },
      { act: ['read'], res: 'doc/1' },
    ),
    permissionCase(
      'pattern: array act expected, all granted',
      { act: ['read', 'write'], res: 'doc/1' },
      { act: 'test/*', res: 'doc/1' },
    ),
    permissionCase(
      'pattern: string res',
      { act: 'read', res: 'doc/1' },
      { act: 'read', res: 'doc/10' },
    ),
    permissionCase(
      'pattern: array res granted, any entry',
      { act: 'read', res: 'doc/2' },
      { act: 'read', res: ['doc/1', 'doc/2'] },
    ),
    permissionCase(
      'pattern: array res expected, every entry',
      { act: 'read', res: ['doc/1', 'doc/2'] },
      { act: 'read', res: ['doc/1', 'doc/3'] },
    ),
    permissionCase(
      'pattern: array res expected, all granted',
      { act: 'read', res: ['doc/1', 'doc/2'] },
      { act: 'read', res: 'doc/*' },
    ),
    permissionCase(
      'pattern: empty array expected',
      { act: [], res: 'doc/1' },
      { act: 'read', res: 'doc/1' },
    ),
    permissionCase(
      'pattern: empty array granted',
      { act: 'read', res: 'doc/1' },
      { act: [], res: 'doc/1' },
    ),
    permissionCase(
      'pattern: empty string granted',
      { act: 'read', res: 'doc/1' },
      { act: '', res: 'doc/1' },
    ),
    { name: 'pattern: isMatch exact', input: { kind: 'isMatch', expected: 'a/b', actual: 'a/b' } },
    { name: 'pattern: isMatch *', input: { kind: 'isMatch', expected: 'a/b', actual: '*' } },
    {
      name: 'pattern: isMatch * expected',
      input: { kind: 'isMatch', expected: '*', actual: 'a/b' },
    },
    { name: 'pattern: isMatch mismatch', input: { kind: 'isMatch', expected: 'a/b', actual: 'a' } },
    patternCase('pattern: valid pattern', 'foo/bar/baz'),
    patternCase('pattern: valid wildcard', 'foo/*'),
    patternCase('pattern: valid key fragment', '#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'),
    patternCase('pattern: invalid pattern', 'foo//bar'),
    patternCase('pattern: invalid empty string', ''),
    patternCase('pattern: invalid control character', 'foo\nbar'),
    patternCase('pattern: invalid leading slash', '/foo'),
    patternCase('pattern: invalid trailing slash', 'foo/'),
    patternCase('pattern: invalid path traversal', 'foo/../bar'),
    patternCase('pattern: invalid wildcard not last', '*/foo'),
    patternCase('pattern: invalid wildcard not standalone', 'foo*'),
    patternCase('pattern: invalid characters', 'foo bar'),
    patternCase('pattern: invalid entry in an array', ['test/read', '../bad']),
    patternCase('pattern: empty array', []),
  ]

  // Every row of the `hasPermission` and `assertValidPattern` tables in lib.test.ts.
  const rows: Array<[string, Permission, Permission]> = [
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: 'foo/bar' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: 'foo/baz' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: 'foo/*' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: '*' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: '' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/write', res: 'foo/bar' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: 'test/*', res: 'foo/bar' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: '*', res: 'foo/bar' }],
    ['single', { act: 'test/read', res: 'foo/bar' }, { act: '', res: 'foo/bar' }],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: 'test/read', res: ['foo/foo', 'foo/baz'] },
    ],
    ['any', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: ['foo/foo', 'foo/*'] }],
    ['any', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: ['foo/foo', '*'] }],
    ['any', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: ['foo/foo', ''] }],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: ['test/other', 'test/read'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: ['test/other', 'test/write'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: ['test/other', 'test/*'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: ['test/other', '*'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'any',
      { act: 'test/read', res: 'foo/bar' },
      { act: ['test/other', ''], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
      { act: 'test/read', res: ['foo/foo', 'foo/baz'] },
    ],
    [
      'every',
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
      { act: 'test/read', res: ['foo/foo', 'foo/*'] },
    ],
    [
      'every',
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
      { act: 'test/read', res: ['foo/foo', ''] },
    ],
    [
      'every',
      { act: 'test/read', res: ['foo/foo', 'foo/bar'] },
      { act: 'test/read', res: 'foo/*' },
    ],
    ['every', { act: 'test/read', res: ['foo/foo', 'foo/bar'] }, { act: 'test/read', res: '*' }],
    ['every', { act: 'test/read', res: ['foo/foo', 'foo/bar'] }, { act: 'test/read', res: '' }],
    [
      'every',
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: ['test/read', 'test/delete'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read', 'test/*'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read', '*'], res: ['foo/foo', 'foo/bar'] },
    ],
    [
      'every',
      { act: ['test/read', 'test/write'], res: ['foo/foo', 'foo/bar'] },
      { act: ['test/read', ''], res: ['foo/foo', 'foo/bar'] },
    ],
    ['prefix', { act: 'test/read', res: 'foo/bar' }, { act: 'test/read', res: 'foo/bar/baz' }],
    ['prefix', { act: 'test/read', res: 'foo' }, { act: 'test/read', res: 'foo/bar/baz' }],
    ['prefix', { act: 'test', res: 'foo/bar' }, { act: 'test/read', res: 'foo/bar' }],
    ['prefix', { act: 'test/read', res: 'foo/bar/baz' }, { act: 'test/read', res: 'foo/bar' }],
    ['prefix', { act: 'test/read/extra', res: 'foo/bar' }, { act: 'test/read', res: 'foo/bar' }],
    ['prefix', { act: 'test/read', res: 'foo/bar/baz' }, { act: 'test/read', res: 'foo/*' }],
    ['prefix', { act: 'test/read', res: 'foo/bar/baz' }, { act: 'test/read', res: 'foo/bar/*' }],
    ['depth', { act: 'x', res: 'a/b' }, { act: 'x', res: 'a' }],
    ['depth', { act: 'x', res: 'a' }, { act: 'x', res: 'a/b' }],
  ]
  const fragment = '#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
  const other = '#z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG'
  rows.push(
    ['fragment', { act: 'revoke', res: fragment }, { act: 'revoke', res: fragment }],
    ['fragment', { act: 'revoke', res: fragment }, { act: 'revoke', res: other }],
    ['fragment', { act: 'revoke', res: fragment }, { act: 'revoke', res: '*' }],
    ['fragment', { act: 'revoke', res: other }, { act: 'revoke', res: fragment }],
  )
  rows.forEach(([table, expected, granted], index) => {
    cases.push(permissionCase(`pattern: table ${table} #${index}`, expected, granted))
  })
  const patterns: Array<string | Array<string>> = [
    'test',
    'test/read',
    '*',
    'test/*',
    'foo/bar/*',
    'my-action',
    'my_resource',
    'v1.0/api',
    'ns:action',
    '../admin',
    './hidden',
    'foo\x00bar',
    'foo\rbar',
    '*bar',
    'foo/*/bar',
    '#z6Mk*',
    ['test/read', 'test/write'],
  ]
  patterns.forEach((pattern, index) => {
    cases.push(patternCase(`pattern: table validity #${index}`, pattern))
  })
  return cases
}

// ── chain ───────────────────────────────────────────────────────────────────────────────────────

async function chainCases(): Promise<Array<Case>> {
  const root = key(1)
  const a = key(2)
  const b = key(3)
  const c = key(4)
  const exp = T + HOUR
  const rootToA = await jwt(root, { sub: root.id, aud: a.id, act: 'write', res: '*', exp })
  const narrowRootToA = await jwt(root, {
    sub: root.id,
    aud: a.id,
    act: 'write',
    res: 'doc/*',
    exp,
  })
  const aToB = await jwt(a, { sub: root.id, aud: b.id, act: 'write', res: 'doc/*', exp })
  const aToBNarrow = await jwt(a, { sub: root.id, aud: b.id, act: 'write', res: 'doc/1', exp })
  const aToBWide = await jwt(a, { sub: root.id, aud: b.id, act: 'write', res: '*', exp })
  const aToBLate = await jwt(a, {
    sub: root.id,
    aud: b.id,
    act: 'write',
    res: 'doc/*',
    exp: exp + HOUR,
  })
  const cToB = await jwt(c, { sub: root.id, aud: b.id, act: 'write', res: 'doc/*', exp })
  const aToBOtherSubject = await jwt(a, { sub: c.id, aud: b.id, act: 'write', res: 'doc/*', exp })
  const selfIssued = { iss: root.id, sub: root.id, aud: a.id, act: 'write', res: 'doc/*', exp }
  const rootToAny = await jwt(root, { sub: root.id, aud: a.id, act: '*', res: '*', exp })
  const malformed: Array<[string, Fields]> = [
    ['no act or res', {}],
    ['a number act', { act: 5, res: 'doc/1' }],
    ['a non-string act entry', { act: ['*', 5], res: 'doc/1' }],
    ['a number res', { act: 'write', res: 5 }],
  ]
  const leafOf = (shape: Fields): Fields => {
    return { iss: a.id, sub: root.id, aud: b.id, exp, ...shape }
  }
  return [
    capCase('chain: self-issued', selfIssued),
    capCase(
      'chain: self-issued, permission not granted',
      selfIssued,
      {},
      { act: 'read', res: 'x' },
    ),
    chainCase('chain: self-issued (checkDelegationChain)', selfIssued, []),
    capCase('chain: one link', invocation(a.id, root.id, [rootToA])),
    capCase('chain: two links', invocation(b.id, root.id, [aToB, rootToA])),
    chainCase(
      'chain: two links (checkDelegationChain)',
      { iss: b.id, sub: root.id, aud: c.id, act: 'write', res: 'doc/1', exp },
      [aToB, rootToA],
    ),
    capCase('chain: narrower at the last hop', invocation(b.id, root.id, [aToBNarrow, rootToA])),
    capCase(
      'chain: narrower at the last hop, request outside it',
      invocation(b.id, root.id, [aToBNarrow, rootToA]),
      {},
      { act: 'write', res: 'doc/2' },
    ),
    capCase('chain: widening at a link', invocation(b.id, root.id, [aToBWide, narrowRootToA])),
    chainCase('chain: widening at a link (checkDelegationChain)', payloadOf(aToBWide), [
      narrowRootToA,
    ]),
    capCase('chain: exp beyond the parent', invocation(b.id, root.id, [aToBLate, rootToA])),
    capCase('chain: audience mismatch between links', invocation(b.id, root.id, [cToB, rootToA])),
    capCase(
      'chain: subject mismatch between links',
      invocation(b.id, root.id, [aToBOtherSubject, rootToA]),
    ),
    capCase(
      'chain: invocation issuer is not the leaf audience',
      invocation(c.id, root.id, [aToB, rootToA]),
    ),
    capCase('chain: no capability', { iss: a.id, sub: root.id }),
    // A permission that is not a string or an array of strings matches nothing, even under `*`.
    ...malformed.flatMap(([label, shape]) => [
      chainCase(`chain: ${label} under write/* (checkDelegationChain)`, leafOf(shape), [rootToA]),
      chainCase(`chain: ${label} under */* (checkDelegationChain)`, leafOf(shape), [rootToAny]),
    ]),
    capCase('chain: self-issued, a non-string act entry', { ...selfIssued, act: ['*', 5] }),
    capCase('chain: self-issued, a number act', { ...selfIssued, act: 5 }),
    // `cap` entries that are not strings: the depth bound first, then each link in turn.
    capCase('chain: a number cap', { iss: a.id, sub: root.id, cap: 5 }),
    capCase('chain: a number link', invocation(a.id, root.id, [5])),
    capCase('chain: a null link', invocation(a.id, root.id, [null])),
    capCase('chain: a number link after a valid one', invocation(b.id, root.id, [aToB, 5])),
    capCase(
      'chain: non-string links past the depth bound',
      invocation(a.id, root.id, [5, 5, 5, 5, 5, 5]),
    ),
    capCase('chain: a token-object cap', { iss: a.id, sub: root.id, cap: tokenObject(rootToA) }),
    capCase('chain: a token-object link', invocation(a.id, root.id, [tokenObject(rootToA)])),
    capCase(
      'chain: a token-object link after a valid one',
      invocation(b.id, root.id, [aToB, tokenObject(rootToA)]),
    ),
    capCase('chain: a presented capability with a token-object link', {
      ...payloadOf(aToB),
      cap: [tokenObject(rootToA)],
    }),
  ]
}

// ── depth ───────────────────────────────────────────────────────────────────────────────────────

async function depthCases(): Promise<Array<Case>> {
  const root = key(1)
  const holders = [root]
  // Leaf first, as `cap` carries them.
  const links: Array<string> = []
  for (let i = 1; i <= 6; i++) {
    const from = holders[i - 1]
    if (from == null) throw new Error('fixture')
    const to = key(10 + i)
    links.unshift(
      await jwt(from, { sub: root.id, aud: to.id, act: 'write', res: '*', exp: T + HOUR }),
    )
    holders.push(to)
  }
  const chainOf = (depth: number): Fields => {
    const holder = holders[depth]
    if (holder == null) throw new Error('fixture')
    return invocation(holder.id, root.id, links.slice(links.length - depth))
  }
  const finalPayload = (depth: number): Fields => {
    const holder = holders[depth]
    if (holder == null) throw new Error('fixture')
    return {
      iss: holder.id,
      sub: root.id,
      aud: key(99).id,
      act: 'write',
      res: 'doc/1',
      exp: T + HOUR,
    }
  }
  return [
    capCase('depth: depth 4', chainOf(4)),
    capCase('depth: depth 5', chainOf(5)),
    capCase('depth: maxDepth 1 with two links', chainOf(2), { maxDepth: 1 }),
    capCase('depth: maxDepth 1 with one link', chainOf(1), { maxDepth: 1 }),
    chainCase('depth: depth 4 (checkDelegationChain)', finalPayload(4), links.slice(2)),
    chainCase('depth: depth 5 (checkDelegationChain)', finalPayload(5), links.slice(1)),
    chainCase(
      'depth: maxDepth 1 with two links (checkDelegationChain)',
      finalPayload(2),
      links.slice(4),
      {
        maxDepth: 1,
      },
    ),
  ]
}

// ── time ────────────────────────────────────────────────────────────────────────────────────────

async function timeCases(): Promise<Array<Case>> {
  const root = key(1)
  const a = key(2)
  const rows: Array<[string, Fields]> = [
    ['exp passed', { exp: T - 1 }],
    ['exp at atTime', { exp: T }],
    ['nbf in the future', { exp: T + HOUR, nbf: T + 60 }],
    ['nbf at atTime', { exp: T + HOUR, nbf: T }],
    ['iat in the future', { exp: T + HOUR, iat: T + 60 }],
    ['iat at atTime', { exp: T + HOUR, iat: T }],
    ['missing iat', { exp: T + HOUR }],
    ['missing exp', {}],
    ['fractional exp', { exp: T + 0.5 }],
    ['fractional exp passed', { exp: T - 0.5 }],
    ['exp: 2**53 + 2', { exp: 2 ** 53 + 2 }],
    ['negative exp', { exp: -1 }],
    ['negative nbf', { exp: T + HOUR, nbf: -1 }],
    ['negative iat', { exp: T + HOUR, iat: -1 }],
  ]
  const cases: Array<Case> = []
  for (const [label, claims] of rows) {
    const grant = { sub: root.id, aud: a.id, act: 'write', res: 'doc/*', ...claims }
    cases.push(capCase(`time: ${label} (presented)`, { iss: root.id, ...grant }))
    cases.push(
      capCase(`time: ${label} (link)`, invocation(a.id, root.id, [await jwt(root, grant)])),
    )
  }
  return cases
}

// A present time claim that is not a number is refused, never coerced. Non-finite numbers have no
// JSON spelling, so only the unit tests cover them.
async function timeTypeCases(): Promise<Array<Case>> {
  const root = key(1)
  const a = key(2)
  const b = key(3)
  const link = await jwt(root, {
    sub: root.id,
    aud: a.id,
    act: 'write',
    res: 'doc/*',
    exp: T + HOUR,
  })
  const values: Array<[string, Json]> = [
    ['a numeric string', '100'],
    ['an empty string', ''],
    ['a one-element array', [100]],
    ['a non-numeric string', 'abc'],
  ]
  const cases: Array<Case> = []
  for (const claim of ['exp', 'nbf', 'iat']) {
    const grant = { act: 'write', res: 'doc/1', exp: T + 60 }
    for (const [label, value] of values) {
      const prefix = `time type: ${claim} ${label}`
      cases.push(
        capCase(`${prefix} (self-issued)`, {
          iss: root.id,
          sub: root.id,
          aud: a.id,
          ...grant,
          [claim]: value,
        }),
        capCase(`${prefix} (presented grant)`, {
          iss: a.id,
          sub: root.id,
          aud: b.id,
          ...grant,
          [claim]: value,
          cap: [link],
        }),
      )
      if (claim === 'exp') {
        cases.push(
          chainCase(
            `${prefix} (child within parent)`,
            { iss: a.id, sub: root.id, aud: b.id, act: 'write', res: 'doc/1', exp: value },
            [link],
          ),
        )
      }
    }
    cases.push(
      capCase(`time type: ${claim} null is no claim (self-issued)`, {
        iss: root.id,
        sub: root.id,
        aud: a.id,
        ...grant,
        [claim]: null,
      }),
    )
  }
  return cases
}

// ── deny ────────────────────────────────────────────────────────────────────────────────────────

async function denyCases(): Promise<Array<Case>> {
  const seed = new Uint8Array(32).fill(81)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const controller = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  const revokeOf = async (target: string): Promise<SignedEvent> => {
    return await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [target] },
    })
  }
  const delegate = key(82)
  const bystander = key(83)
  const manager = key(84)
  const base = { controllerLogs: logsOf(did, [inception]) }
  const revoking = async (target: string): Promise<Fields> => {
    return { controllerLogs: logsOf(did, [inception, await revokeOf(target)]) }
  }
  const mint = async (aud: string): Promise<string> => {
    return await jwt(controller, { sub: did, aud, act: 'write', res: 'doc/1', exp: T + HOUR })
  }
  const toDelegate = await mint(delegate.id)
  const toBystander = await mint(bystander.id)
  const toManager = await jwt(controller, {
    sub: did,
    aud: manager.id,
    act: 'write',
    res: '*',
    exp: T + HOUR,
  })
  const managerToDelegate = await jwt(manager, {
    sub: did,
    aud: delegate.id,
    act: 'write',
    res: 'doc/1',
    exp: T + 1800,
  })
  const presented = {
    iss: did,
    sub: did,
    aud: delegate.id,
    act: 'write',
    res: 'doc/1',
    exp: T + HOUR,
  }
  return [
    capCase('deny: not revoked', invocation(delegate.id, did, [toDelegate]), base),
    capCase(
      'deny: AUDIENCE_REVOKED',
      invocation(delegate.id, did, [toDelegate]),
      await revoking(delegate.id),
    ),
    capCase(
      'deny: another audience on the same log',
      invocation(bystander.id, did, [toBystander]),
      await revoking(delegate.id),
    ),
    capCase('deny: AUDIENCE_REVOKED (presented)', presented, await revoking(delegate.id)),
    capCase('deny: DENY_SET_UNAVAILABLE, a did:kokuin subject with no registry', presented),
    capCase('deny: a did:kokuin subject the registry has no log for', presented, {
      controllerLogs: {},
    }),
    capCase(
      'deny: a revoked intermediate audience',
      invocation(delegate.id, did, [managerToDelegate, toManager]),
      await revoking(manager.id),
    ),
    capCase(
      'deny: a revoked intermediate audience, control',
      invocation(delegate.id, did, [managerToDelegate, toManager]),
      base,
    ),
    // A registered method without `resolveDenySet` enforces no deny set.
    capCase(
      'deny: a revoked audience, no resolveDenySet',
      invocation(delegate.id, did, [toDelegate]),
      {
        ...(await revoking(delegate.id)),
        stripMethods: ['resolveDenySet'],
      },
    ),
    capCase('deny: a revoked audience, no resolveDenySet (presented)', presented, {
      ...(await revoking(delegate.id)),
      stripMethods: ['resolveDenySet'],
    }),
  ]
}

// ── member ──────────────────────────────────────────────────────────────────────────────────────

type Member = { signer: SigningIdentity; key: string; did: string }

async function memberCases(): Promise<Array<Case>> {
  const seed = new Uint8Array(32).fill(72)
  const profile = 0
  const icp = await createInception({ seed, profile })
  const did = didFromInception(icp.event)
  const lease = T + 30 * 86_400
  const head = await headOf(did, { chain: [icp], events: [] })
  const devices = HDKeyStore.fromSeed({ seed: new Uint8Array(32).fill(73) })
  const device = async (index: string, form: 'key' | 'peer' = 'key'): Promise<Member> => {
    const privateKey = await devices.entry(index).provideAsync()
    const plain = createSigningIdentity({ privateKey })
    const encoded = encodeKey({ publicKey: plain.publicKey, alg: 'EdDSA' })
    if (form === 'key') {
      return { signer: plain, key: encoded, did: plain.id }
    }
    const long = peerDID(encoded)
    return {
      signer: createSigningIdentityForDID({ id: long, privateKey }),
      key: encoded,
      did: long,
    }
  }
  const addOf = async (member: Member): Promise<SignedEvent<EpochEvent>> => {
    return await createAdd({
      seed,
      profile,
      did,
      head,
      parents: [head.epoch],
      member: { did: member.did, key: member.key, lease: lease },
    })
  }
  const member = await device('0')
  const added = await addOf(member)
  const add = digestOf(added.event)
  const peer = await device('1', 'peer')
  const peerAdded = await addOf(peer)
  const peerAdd = digestOf(peerAdded.event)
  const stranger = await device('2')
  const attacker = await device('3')
  const edge = key(91)
  const base = { controllerLogs: logsOf(did, [icp], [added, peerAdded]) }
  const rootOnly = { ...base, stripMethods: ['resolveMember'] }
  const root = await createControllerIdentity({ seed, profile, log: { chain: [icp], events: [] } })

  const grant = async (overrides: Fields = {}, signer = member.signer): Promise<string> => {
    return await jwt(signer, {
      sub: did,
      aud: edge.id,
      act: 'write',
      res: 'doc/*',
      iat: T - 60,
      exp: T + HOUR,
      mbr: { add, g: 0 },
      ...overrides,
    })
  }
  const both = (label: string, raw: string, options: Fields = base): Array<Case> => {
    return [
      capCase(`member: ${label} (direct)`, payloadOf(raw), options),
      capCase(`member: ${label} (chain root)`, invocation(edge.id, did, [raw]), options),
    ]
  }

  const reset = await createReset({
    seed,
    profile,
    gen: 1,
    snapshot: { members: [{ did: member.did, key: member.key, add, lease: lease }], deny: [] },
  })
  const afterReset = { controllerLogs: logsOf(did, [icp, reset]) }

  // A long form sharing the peer member's short prefix but embedding the attacker's document.
  const attackerLong = peerDID(attacker.key)
  const forged = asPeerDID(
    `${getPeer4ShortForm(peer.did)}${attackerLong.slice(getPeer4ShortForm(attackerLong).length)}`,
  )
  const attackerPrivate = await devices.entry('3').provideAsync()
  const forgery = await grant(
    { mbr: { add: peerAdd, g: 0 } },
    createSigningIdentityForDID({ id: forged, privateKey: attackerPrivate }),
  )

  return [
    ...both('a valid member-issued root', await grant()),
    ...both(
      'a valid did:peer:4 member-issued root',
      await grant({ mbr: { add: peerAdd, g: 0 } }, peer.signer),
    ),
    chainCase(
      'member: a valid member-issued root (checkDelegationChain)',
      payloadOf(await grant()),
      [],
      base,
    ),
    ...both('MEMBER_GRANT_NOT_MEMBER', await grant({}, stranger.signer)),
    ...both('MEMBER_GRANT_NOT_MEMBER, malformed mbr', await grant({ mbr: { add, g: -1 } })),
    ...both('MEMBER_GRANT_PAST_LEASE', await grant({ iat: lease - HOUR, exp: lease + 1 }), {
      ...base,
      atTime: lease - HOUR,
    }),
    ...both('ending on the lease', await grant({ iat: lease - HOUR, exp: lease }), {
      ...base,
      atTime: lease - HOUR,
    }),
    ...both('MEMBER_GRANT_PAST_LEASE, no exp', await grant({ exp: undefined })),
    ...both('MEMBER_GRANT_TOO_LONG', await grant({ exp: T - 60 + 43_200 + 1 })),
    ...both('the default lifetime exactly', await grant({ exp: T - 60 + 43_200 })),
    ...both('MEMBER_GRANT_TOO_LONG under a narrower limit', await grant(), {
      ...base,
      maxMemberGrantLifetime: 1800,
    }),
    ...both('a wider limit', await grant({ exp: T - 60 + 43_200 + 1 }), {
      ...base,
      maxMemberGrantLifetime: 86_400,
    }),
    ...both('MEMBER_GRANT_NO_IAT', await grant({ iat: undefined })),
    capCase('member: MEMBER_GRANT_KEY_MISMATCH (direct)', payloadOf(forgery), base),
    chainCase(
      'member: MEMBER_GRANT_KEY_MISMATCH (checkDelegationChain)',
      payloadOf(forgery),
      [],
      base,
    ),
    capCase(
      'member: a forged did:peer:4 long form (chain root)',
      invocation(edge.id, did, [forgery]),
      base,
    ),
    ...both('a grant minted before a reset', await grant(), afterReset),
    ...both(
      'a grant at the generation after a reset',
      await grant({ mbr: { add, g: 1 } }),
      afterReset,
    ),
    ...both('MEMBER_GRANT_NO_RESOLVER', await grant(), {}),
    // A registered method without `resolveMember`, as a root-only wrapper leaves it.
    ...both('MEMBER_GRANT_NO_RESOLVER, root-only', await grant(), rootOnly),
    chainCase(
      'member: MEMBER_GRANT_NO_RESOLVER, root-only (checkDelegationChain)',
      payloadOf(await grant()),
      [],
      rootOnly,
    ),
    ...both(
      'the same grant issued by the root, root-only',
      await grant({ mbr: undefined }, root),
      rootOnly,
    ),
    // `String(n)` in the refusal: exponent form past 1e21 and below 1e-6.
    ...both('MEMBER_GRANT_TOO_LONG under a limit of -1e21', await grant(), {
      ...base,
      maxMemberGrantLifetime: -1e21,
    }),
    ...both('MEMBER_GRANT_TOO_LONG under a limit of 1e-7', await grant(), {
      ...base,
      maxMemberGrantLifetime: 1e-7,
    }),
  ]
}

// ── peer4 ───────────────────────────────────────────────────────────────────────────────────────

async function peer4Cases(): Promise<Array<Case>> {
  const alice = await peer4(101)
  const bob = await peer4(102)
  const carol = await peer4(103)
  const signed = async (
    signer: MultiKeyIdentity,
    payload: Fields,
    embedLongForm: boolean,
  ): Promise<string> => {
    return stringifyToken(await signer.signToken({ payload, embedLongForm }))
  }
  const grant = { act: 'foo', res: alice.id }
  const permission = { act: 'foo', res: alice.id }
  const aToBLong = await signed(alice, { sub: alice.id, aud: bob.id, ...grant }, true)
  const aToBShort = await signed(alice, { sub: alice.id, aud: bob.id, ...grant }, false)
  const bToCLong = await signed(bob, { sub: alice.id, aud: carol.id, ...grant }, true)
  const leaf = async (
    holder: MultiKeyIdentity,
    cap: Array<string>,
    embedLongForm: boolean,
  ): Promise<Fields> => {
    return payloadOf(await signed(holder, { sub: alice.id, prc: 'foo', cap }, embedLongForm))
  }
  return [
    capCase(
      'peer4: a long/short mixed chain',
      await leaf(carol, [bToCLong, aToBLong], false),
      { cache: [] },
      permission,
    ),
    capCase(
      'peer4: a long root and a short leaf',
      await leaf(bob, [aToBLong], false),
      { cache: [] },
      permission,
    ),
    capCase(
      'peer4: a short form with no cache entry',
      await leaf(bob, [aToBShort], true),
      { cache: [] },
      permission,
    ),
    capCase(
      'peer4: a short form with no cache',
      await leaf(bob, [aToBShort], true),
      {},
      permission,
    ),
    capCase(
      'peer4: a short form with a cache entry',
      await leaf(bob, [aToBShort], true),
      { cache: [alice.longForm] },
      permission,
    ),
    capCase(
      'peer4: a short form answered by the resolver',
      await leaf(bob, [aToBShort], true),
      { peerResolver: { [alice.id]: alice.longForm } },
      permission,
    ),
  ]
}

// ── revocation ──────────────────────────────────────────────────────────────────────────────────

async function revocationCases(): Promise<Array<Case>> {
  const issuer = key(121)
  const holder = key(122)
  const other = key(123)
  const capOf = async (jti?: string, signer = issuer, aud = holder.id): Promise<string> => {
    return await jwt(signer, {
      sub: signer.id,
      aud,
      act: 'write',
      res: 'doc/*',
      exp: T + HOUR,
      jti,
    })
  }
  const token = await capOf('grant-1')
  const own = (record: string): Revocation => filed(record, 'grant-1', issuer.id)
  const genuine = await revocation(issuer, 'grant-1')

  // An issuer only a registry can resolve: a did:kokuin profile on a fixed seed.
  const seed = new Uint8Array(32).fill(124)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const rotate = await createRotate({
    seed,
    profile: 0,
    did,
    prior: inception.event,
    snapshot: { members: [], deny: [] },
  })
  const leaked = inception.event.k[0]
  if (leaked == null) throw new Error('expected inception key')
  const denying = await createRotate({
    seed,
    profile: 0,
    did,
    prior: rotate.event,
    snapshot: { members: [], deny: [keyTarget(leaked)] },
  })
  const thief = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  const owner = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception, rotate], events: [] },
  })
  const profileToken = await jwt(owner, {
    sub: did,
    aud: holder.id,
    act: 'write',
    res: 'doc/*',
    exp: T + HOUR,
    jti: 'grant-1',
  })
  const rotated = { controllerLogs: logsOf(did, [inception, rotate]) }
  const denied = { controllerLogs: logsOf(did, [inception, rotate, denying]) }
  const byOwner = filed(await revocation(owner, 'grant-1'), 'grant-1', did)
  const byThief = filed(await revocation(thief, 'grant-1'), 'grant-1', did)
  const impostor = createSigningIdentityForDID({
    id: did,
    privateKey: new Uint8Array(32).fill(125),
  })
  const byImpostor = filed(await revocation(impostor, 'grant-1'), 'grant-1', did)

  const unsignedRecord = `${b64({ alg: 'EdDSA', typ: 'JWT' })}.${b64({ jti: 'grant-1', rev: true, iat: T })}.AAAA`

  // A chain whose intermediate carries the revoked jti.
  const third = key(126)
  const parent = await capOf('grant-1')
  const child = await jwt(holder, {
    sub: issuer.id,
    aud: third.id,
    act: 'write',
    res: 'doc/1',
    exp: T + HOUR,
    jti: 'grant-2',
  })
  const chain = invocation(third.id, issuer.id, [child, parent])

  const numericJTI = await jwt(issuer, {
    sub: issuer.id,
    aud: holder.id,
    act: 'write',
    res: 'doc/*',
    exp: T + HOUR,
    jti: 7,
  })

  // Only a token handed to the hook unverified can lack a string `iss`.
  const unsigned = (payload: Fields): string => {
    return `${b64({ alg: 'EdDSA', typ: 'JWT' })}.${b64(payload)}.AAAA`
  }
  const grantClaims = { sub: issuer.id, aud: holder.id, act: 'write', res: 'doc/*', jti: 'grant-1' }
  const numericISS = unsigned({ iss: 7, ...grantClaims })
  const missingISS = unsigned(grantClaims)

  return [
    revocationCase('revocation: not revoked', token, []),
    revocationCase('revocation: a revoked leaf', token, [own(genuine)]),
    capCase(
      'revocation: a revoked leaf (checkCapability)',
      invocation(holder.id, issuer.id, [token]),
      {
        revocations: [own(genuine)],
      },
    ),
    capCase('revocation: a revoked intermediate', chain, {
      revocations: [filed(genuine, 'grant-1', issuer.id)],
    }),
    capCase('revocation: a revoked intermediate, control', chain, { revocations: [] }),
    chainCase(
      'revocation: a revoked intermediate (checkDelegationChain)',
      payloadOf(child),
      [parent],
      {
        revocations: [filed(genuine, 'grant-1', issuer.id)],
      },
    ),
    revocationCase('revocation: a record by another issuer is ignored', token, [
      own(await revocation(other, 'grant-1')),
    ]),
    revocationCase('revocation: a record for another jti is ignored', token, [
      own(await revocation(issuer, 'grant-2')),
    ]),
    revocationCase('revocation: rev: false is ignored', token, [
      own(await jwt(issuer, { jti: 'grant-1', rev: false, iat: T })),
    ]),
    revocationCase('revocation: a record with no rev is ignored', token, [
      own(await jwt(issuer, { jti: 'grant-1', iat: T })),
    ]),
    revocationCase('revocation: a bad signature is ignored', token, [
      own(resigned(genuine, 'AAAA')),
    ]),
    revocationCase('revocation: a record with no iss is ignored', token, [own(unsignedRecord)]),
    revocationCase('revocation: an unresolvable same-issuer record throws', profileToken, [
      byOwner,
    ]),
    revocationCase(
      'revocation: a resolvable same-issuer record revokes',
      profileToken,
      [byOwner],
      rotated,
    ),
    revocationCase('revocation: a record signed by a denied key', profileToken, [byThief], denied),
    // Without `resolveDenySet` the denied key cannot be told apart from a key never published.
    revocationCase(
      'revocation: a record signed by a denied key, no resolveDenySet',
      profileToken,
      [byThief],
      { ...denied, stripMethods: ['resolveDenySet'] },
    ),
    revocationCase(
      'revocation: a record signed by a rotated-away key',
      profileToken,
      [byThief],
      rotated,
    ),
    revocationCase(
      'revocation: a record signed by a key never published is ignored',
      profileToken,
      [byImpostor],
      denied,
    ),
    revocationCase('revocation: a backend fault propagates', token, [], { revocationFault: true }),
    revocationCase('revocation: a token with no jti is not looked up', await capOf(undefined), [], {
      revocationFault: true,
    }),
    revocationCase('revocation: a non-string jti is refused', numericJTI, []),
    revocationCase('revocation: a non-string jti is refused before the backend', numericJTI, [], {
      revocationFault: true,
    }),
    revocationCase('revocation: a non-string iss is refused', numericISS, []),
    revocationCase('revocation: a non-string iss is refused before the backend', numericISS, [], {
      revocationFault: true,
    }),
    revocationCase('revocation: a missing iss is refused', missingISS, []),
    capCase(
      'revocation: a link with a non-string jti is refused (checkCapability)',
      invocation(holder.id, issuer.id, [numericJTI]),
      { revocations: [own(genuine)] },
    ),
  ]
}

// ── unit ────────────────────────────────────────────────────────────────────────────────────────

async function unitLibCases(): Promise<Array<Case>> {
  const name = (test: string) => `unit: lib: ${test}`
  const cases: Array<Case> = []

  {
    const test = name(
      'checkDelegationChain() last payload should be issued by subject and not expired',
    )
    cases.push(
      chainCase(`${test} (self-issued)`, { iss: 'did:test:123', sub: 'did:test:123' }, []),
      chainCase(
        `${test} (expired)`,
        { iss: 'did:test:123', sub: 'did:test:123', exp: T - 1000 },
        [],
      ),
      chainCase(
        `${test} (not yet valid)`,
        { iss: 'did:test:123', sub: 'did:test:123', nbf: T + 1000 },
        [],
      ),
      chainCase(
        `${test} (issuer is not subject)`,
        { iss: 'did:test:123', sub: 'did:test:456' },
        [],
      ),
    )
  }

  const [sa, sb, sc, sd] = [key(201), key(202), key(203), key(204)]
  {
    const toB = await jwt(sa, { sub: sa.id, aud: sb.id, act: '*', res: 'foo/*' })
    const toC = await jwt(sb, {
      sub: sa.id,
      aud: sc.id,
      act: 'test/*',
      res: ['foo/bar', 'foo/baz'],
    })
    const toD = await jwt(sc, {
      sub: sa.id,
      aud: sd.id,
      act: ['test/read', 'test/write'],
      res: 'foo/baz',
    })
    cases.push(
      chainCase(name('checkDelegationChain() validates the full chain'), payloadOf(toD), [
        toC,
        toB,
      ]),
    )
  }
  {
    const toB = await jwt(sa, { sub: sa.id, aud: sb.id, act: '*', res: ['foo/*'] })
    const toC = await jwt(sb, {
      sub: sa.id,
      aud: sc.id,
      act: 'test/*',
      res: ['foo/bar', 'foo/baz'],
    })
    const toD = await jwt(sc, { sub: sa.id, aud: sd.id, act: 'test/*', res: ['foo/baz'] })
    const request = await jwt(sd, { sub: sa.id, prc: 'test/call', cap: [toD, toC, toB] })
    cases.push(
      capCase(
        name('checkCapability() validates the full chain'),
        payloadOf(request),
        {},
        {
          act: 'test/call',
          res: 'foo/baz',
        },
      ),
    )
  }
  {
    const read = { act: 'test/read', res: 'foo/bar' }
    const expired = await jwt(sa, { sub: sa.id, aud: sb.id, ...read, exp: T - 100 })
    const bobExpired = await jwt(sb, { sub: sa.id, ...read, cap: expired })
    cases.push(
      capCase(
        name('checkCapability() rejects expired capability token'),
        payloadOf(bobExpired),
        {},
        read,
      ),
    )
    const valid = await jwt(sa, { sub: sa.id, aud: sb.id, ...read, exp: T + 100 })
    const bobValid = await jwt(sb, { sub: sa.id, ...read, exp: T + 100, cap: valid })
    cases.push(
      capCase(
        name(
          'checkCapability() honors atTime for the leaf capability — valid-when-issued passes despite later expiry',
        ),
        payloadOf(bobValid),
        {},
        read,
      ),
    )
  }
  {
    const alice = key(205)
    const read = await jwt(alice, { sub: alice.id, act: 'test/read', res: 'foo/bar' })
    const wildcard = await jwt(alice, { sub: alice.id, act: '*', res: 'foo/*' })
    const bare = await jwt(alice, { sub: alice.id })
    const prefix = 'checkCapability() - self-issued tokens (C-02)'
    cases.push(
      capCase(
        name(`${prefix} validates permissions even for self-issued tokens (granted)`),
        payloadOf(read),
        {},
        {
          act: 'test/read',
          res: 'foo/bar',
        },
      ),
      capCase(
        name(`${prefix} validates permissions even for self-issued tokens (other act)`),
        payloadOf(read),
        {},
        {
          act: 'test/write',
          res: 'foo/bar',
        },
      ),
      capCase(
        name(`${prefix} validates resource even for self-issued tokens`),
        payloadOf(read),
        {},
        {
          act: 'test/read',
          res: 'foo/baz',
        },
      ),
      capCase(
        name(`${prefix} respects wildcard permissions for self-issued tokens (covered)`),
        payloadOf(wildcard),
        {},
        {
          act: 'test/read',
          res: 'foo/bar',
        },
      ),
      capCase(
        name(`${prefix} respects wildcard permissions for self-issued tokens (not covered)`),
        payloadOf(wildcard),
        {},
        { act: 'test/read', res: 'bar/baz' },
      ),
      capCase(
        name(`${prefix} requires act and res claims for self-issued tokens`),
        payloadOf(bare),
        {},
        {
          act: 'test/read',
          res: 'foo/bar',
        },
      ),
    )
  }
  {
    const prefix = 'checkDelegationChain() - depth limits (H-04)'
    const buildChain = async (signers: Array<SigningIdentity>): Promise<Array<string>> => {
      const capabilities: Array<string> = []
      for (let i = 0; i < signers.length - 1; i++) {
        const from = signers[i]
        const to = signers[i + 1]
        const first = signers[0]
        if (from == null || to == null || first == null) throw new Error('fixture')
        capabilities.push(await jwt(from, { sub: first.id, aud: to.id, act: '*', res: '*' }))
      }
      return capabilities
    }
    const signersOf = (count: number, from: number): Array<SigningIdentity> => {
      return Array.from({ length: count }, (_, i) => key(from + i))
    }
    const finalOf = (signers: Array<SigningIdentity>): Fields => {
      return {
        iss: signers[signers.length - 1]?.id,
        sub: signers[0]?.id,
        act: 'test',
        res: 'foo',
      }
    }
    const long = signersOf(25, 210)
    cases.push(
      chainCase(
        name(`${prefix} rejects delegation chains exceeding max depth`),
        finalOf(long),
        (await buildChain(long)).reverse(),
      ),
    )
    const five = signersOf(5, 240)
    const fiveChain = (await buildChain(five)).reverse()
    cases.push(
      chainCase(
        name(`${prefix} accepts delegation chains within max depth`),
        finalOf(five),
        fiveChain,
      ),
      chainCase(name(`${prefix} respects custom maxDepth option (2)`), finalOf(five), fiveChain, {
        maxDepth: 2,
      }),
      chainCase(name(`${prefix} respects custom maxDepth option (10)`), finalOf(five), fiveChain, {
        maxDepth: 10,
      }),
    )
    const six = signersOf(6, 250)
    const sixChain = await buildChain(six)
    const permission = { act: 'test', res: 'foo' }
    cases.push(
      capCase(
        name(
          `${prefix} counts the capability checkCapability peels off against maxDepth (five links)`,
        ),
        invocation(six[5]?.id ?? '', six[0]?.id ?? '', [...sixChain].reverse()),
        {},
        permission,
      ),
      capCase(
        name(
          `${prefix} counts the capability checkCapability peels off against maxDepth (four links)`,
        ),
        invocation(six[4]?.id ?? '', six[0]?.id ?? '', sixChain.slice(0, 4).reverse()),
        {},
        permission,
      ),
    )
  }
  {
    const signer = key(206)
    cases.push(
      chainCase(
        name('TOCTOU time consistency (M-05) checkDelegationChain checks iat against atTime'),
        { iss: signer.id, sub: signer.id, act: 'test', res: 'foo', iat: T - 10 },
        [],
      ),
    )
  }
  {
    const prefix = 'checkCapability() - a capability presented directly rather than invoked'
    const [root, manager, device] = [key(207), key(208), key(209)]
    const exp = T + HOUR
    const parent = await jwt(root, { sub: root.id, aud: manager.id, act: 'write', res: '*', exp })
    const leaf = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: 'doc/1',
      exp,
      cap: [parent],
    })
    const widened = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'read',
      res: '*',
      exp,
      cap: [parent],
    })
    const overreaching = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: ['write', 'delete'],
      res: '*',
      exp,
      cap: [parent],
    })
    const direct = await jwt(root, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: 'doc/1',
      exp,
    })
    cases.push(
      capCase(name(`${prefix} the presented capability grants what it names`), payloadOf(leaf)),
      capCase(
        name(
          `${prefix} a request the presented capability does not name is refused, whatever its parent grants`,
        ),
        payloadOf(leaf),
        {},
        { act: 'write', res: 'doc/999' },
      ),
      capCase(
        name(`${prefix} an action the presented capability does not name is refused`),
        payloadOf(widened),
      ),
      capCase(
        name(
          `${prefix} the parent still has to cover the presented capability, not merely the request`,
        ),
        payloadOf(overreaching),
        {},
        { act: 'delete', res: 'doc/1' },
      ),
      capCase(
        name(
          `${prefix} an invocation names no grant of its own and is still checked against its chain (granted)`,
        ),
        invocation(device.id, root.id, [direct]),
      ),
      capCase(
        name(
          `${prefix} an invocation names no grant of its own and is still checked against its chain (outside)`,
        ),
        invocation(device.id, root.id, [direct]),
        {},
        { act: 'write', res: 'doc/999' },
      ),
    )
    const soundParent = await jwt(root, {
      sub: root.id,
      aud: manager.id,
      act: 'write',
      res: '*',
      exp: T + 7200,
    })
    const leafWith = async (claims: Fields): Promise<Fields> => {
      return payloadOf(
        await jwt(manager, {
          sub: root.id,
          aud: device.id,
          act: 'write',
          res: '*',
          cap: [soundParent],
          ...claims,
        }),
      )
    }
    const time = `${prefix} its own time claims, one at a time`
    cases.push(
      capCase(
        name(`${time} sound claims verify at the reference time`),
        await leafWith({
          exp: T + HOUR,
          nbf: T - 60,
          iat: T - 60,
        }),
      ),
      capCase(name(`${time} an expired one is refused`), await leafWith({ exp: T - 1 })),
      capCase(
        name(`${time} a not-yet-valid one is refused`),
        await leafWith({ exp: T + HOUR, nbf: T + 60 }),
      ),
      capCase(
        name(`${time} one issued in the future is refused`),
        await leafWith({ exp: T + HOUR, iat: T + 60 }),
      ),
    )
  }
  return cases
}

async function unitAtkChainCases(): Promise<Array<Case>> {
  const name = (test: string) => `unit: atk-chain: ${test}`
  const cases: Array<Case> = []
  const root = key(130)
  const delegate = async (
    from: SigningIdentity,
    to: SigningIdentity,
    fields: { act?: string; res?: string; exp?: number; parent?: string },
  ): Promise<string> => {
    return await jwt(from, {
      sub: root.id,
      aud: to.id,
      act: fields.act ?? 'write',
      res: fields.res ?? '*',
      exp: fields.exp,
      cap: fields.parent == null ? undefined : [fields.parent],
    })
  }

  const rows = [
    { label: 'earlier expiry', bounded: true, offset: -1 },
    { label: 'equal expiry', bounded: true, offset: 0 },
    { label: 'later expiry', bounded: true, offset: 1 },
    { label: 'missing expiry', bounded: true, offset: undefined },
    { label: 'unbounded parent and child', bounded: false, offset: undefined },
    { label: 'unbounded parent and bounded child', bounded: false, offset: 1 },
  ]
  const [manager, device, connector] = [key(131), key(132), key(133)]
  const expiry = T + HOUR
  for (const { label, bounded, offset } of rows) {
    const parent = await jwt(root, {
      sub: root.id,
      aud: manager.id,
      act: 'write',
      res: '*',
      exp: bounded ? expiry : undefined,
    })
    const child = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: 'doc/1',
      exp: offset == null ? undefined : expiry + offset,
      cap: [parent],
    })
    const prefix = 'child expiry attenuation during verification'
    cases.push(
      capCase(name(`${prefix} presented capability ${label}`), payloadOf(child)),
      chainCase(name(`${prefix} delegation chain ${label}`), payloadOf(child), [parent]),
      capCase(
        name(`${prefix} invocation chain ${label}`),
        invocation(device.id, root.id, [child, parent]),
      ),
    )
  }
  {
    const parent = await delegate(root, device, { exp: expiry })
    cases.push(
      capCase(
        name(
          'child expiry attenuation during verification an invocation without expiry over a bounded capability passes',
        ),
        invocation(device.id, root.id, [parent]),
      ),
    )
  }
  for (const label of ['later expiry', 'missing expiry']) {
    const parent = await delegate(root, manager, { exp: expiry })
    const intermediate = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: '*',
      exp: label === 'later expiry' ? expiry + 1 : undefined,
    })
    const leaf = await jwt(device, {
      sub: root.id,
      aud: connector.id,
      act: 'write',
      res: 'doc/1',
      exp: expiry - 1,
    })
    const test = name(
      `child expiry attenuation during verification rejects an intermediate with ${label}`,
    )
    cases.push(
      capCase(
        `${test} (checkCapability)`,
        invocation(connector.id, root.id, [leaf, intermediate, parent]),
      ),
      chainCase(`${test} (checkDelegationChain)`, payloadOf(leaf), [intermediate, parent]),
    )
  }
  {
    const test = name(
      'ATTACK: a delegated capability presented directly to checkCapability the presented capability’s own act/res are enforced, not just its parent’s',
    )
    const parent = await delegate(root, manager, { act: 'write', res: '*', exp: expiry })
    const leaf = payloadOf(
      await delegate(manager, device, { act: 'write', res: 'doc/1', exp: expiry, parent }),
    )
    cases.push(
      capCase(`${test} (outside the leaf)`, leaf, {}, { act: 'write', res: 'doc/999' }),
      capCase(`${test} (control)`, leaf),
      capCase(`${test} (outside the parent)`, leaf, {}, { act: 'delete', res: 'doc/1' }),
    )
  }
  {
    const test = name(
      'ATTACK: a delegated capability presented directly to checkCapability the presented capability’s own exp and iat are enforced',
    )
    const later = T + 1800
    const parent = await delegate(root, manager, { act: 'write', res: '*', exp: T + HOUR })
    const expired = payloadOf(
      await delegate(manager, device, { act: 'write', res: '*', exp: T + 60, parent }),
    )
    const shortParent = await delegate(root, manager, { act: 'write', res: '*', exp: T + 60 })
    const child = payloadOf(
      await jwt(manager, {
        sub: root.id,
        aud: device.id,
        act: 'write',
        res: '*',
        exp: T + HOUR,
        cap: [shortParent],
      }),
    )
    cases.push(
      capCase(`${test} (expired leaf)`, expired, { atTime: later }),
      capCase(`${test} (expired parent)`, child, { atTime: later }),
    )
  }
  {
    const holders = [root]
    const chain: Array<string> = []
    for (let i = 0; i < 8; i++) {
      const from = holders[i]
      if (from == null) throw new Error('fixture')
      const next = key(134 + i)
      chain.unshift(
        await delegate(from, next, { act: 'write', res: '*', exp: expiry, parent: chain[0] }),
      )
      holders.push(next)
    }
    for (let links = 1; links <= 8; links++) {
      cases.push(
        capCase(
          name(
            `ATTACK: the depth cap the default admits no more than DEFAULT_MAX_DELEGATION_DEPTH links (${links})`,
          ),
          invocation(holders[links]?.id ?? '', root.id, chain.slice(chain.length - links)),
        ),
      )
    }
  }
  {
    const test = name(
      'ATTACK: a capability with no expiry at all a capability with no exp verifies arbitrarily far in the future, by decision',
    )
    const farFuture = T + 100 * 365 * 24 * 3600
    const eternal = await delegate(root, device, { act: 'write', res: '*' })
    const bounded = await delegate(root, device, { act: 'write', res: '*', exp: expiry })
    cases.push(
      capCase(`${test} (no exp)`, invocation(device.id, root.id, [eternal]), { atTime: farFuture }),
      capCase(`${test} (control)`, invocation(device.id, root.id, [bounded]), {
        atTime: farFuture,
      }),
    )
  }
  {
    const test = name(
      'ATTACK: nbf and iat on the presented capability a not-yet-valid, future-issued presented capability is rejected',
    )
    const future = T + 86_400
    const parent = await delegate(root, manager, { act: 'write', res: '*', exp: expiry })
    const leaf = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: '*',
      exp: expiry,
      nbf: future,
      iat: future,
      cap: [parent],
    })
    const badParent = await jwt(root, {
      sub: root.id,
      aud: manager.id,
      act: 'write',
      res: '*',
      exp: expiry,
      nbf: future,
      iat: future,
    })
    const childOfBad = await jwt(manager, {
      sub: root.id,
      aud: device.id,
      act: 'write',
      res: '*',
      exp: expiry,
      cap: [badParent],
    })
    cases.push(
      capCase(`${test} (on the leaf)`, payloadOf(leaf)),
      capCase(`${test} (on the parent)`, payloadOf(childOfBad)),
    )
  }
  return cases
}

/** The did:kokuin fixture atk-deny-enforcement.test.ts and controller-deny.test.ts share. */
async function sharedProfile(fill: number) {
  const seed = new Uint8Array(32).fill(fill)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const controller = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  const settle = async (prior: SignedEvent['event'], deny: Array<string>): Promise<SignedEvent> => {
    return await createRotate({ seed, profile: 0, did, prior, snapshot: { members: [], deny } })
  }
  const revokeOf = async (target: string) => await settle(inception.event, [target])
  const logs = (chain: Array<SignedEvent>): Fields => ({ controllerLogs: logsOf(did, chain) })
  return { seed, inception, did, controller, settle, revokeOf, logs }
}

async function unitDenyCases(): Promise<Array<Case>> {
  const cases: Array<Case> = []
  const { seed, inception, did, controller, settle, revokeOf, logs } = await sharedProfile(31)
  const delegate = key(41)
  const bystander = key(43)
  const mintFor = async (aud: string, signer = controller): Promise<string> => {
    return await jwt(signer, { sub: did, aud, act: 'write', res: 'doc/1', exp: T + HOUR })
  }
  const base = logs([inception])

  {
    const name = (test: string) =>
      `unit: atk-deny-enforcement: deny-set enforcement: is a revoked audience actually REFUSED? ${test}`
    const cap = await mintFor(delegate.id)
    const revoke = await revokeOf(delegate.id)
    const row1 = name('ROW 1 (attack): a revoked device presents its still-unexpired capability')
    cases.push(
      capCase(`${row1} (before)`, invocation(delegate.id, did, [cap]), base),
      capCase(`${row1} (after)`, invocation(delegate.id, did, [cap]), logs([inception, revoke])),
      capCase(
        name(
          'ROW 2 (control: denial is the cause, not the revoke event): a bystander still verifies',
        ),
        invocation(bystander.id, did, [await mintFor(bystander.id)]),
        logs([inception, revoke]),
      ),
    )
    const folded = await foldLog({ did, input: { chain: [inception, revoke], events: [] } })
    if (!folded.ok) throw new Error('fixture')
    const priorState = folded.states[1]
    if (priorState == null) throw new Error('fixture')
    const forged = {
      event: { v: 1, t: 'nop', i: did, g: 0, s: 99, p: priorState.digest, crit: false, d: [] },
      sigs: [],
    }
    const row3 = name(
      'ROW 3: a forged unsigned non-critical event appended after the revoke does NOT clear it',
    )
    cases.push(
      capCase(`${row3} (forged tail)`, invocation(delegate.id, did, [cap]), {
        controllerLogs: { [did]: { chain: [inception, revoke, forged], events: [] } },
      }),
      capCase(`${row3} (control)`, invocation(delegate.id, did, [cap]), logs([inception, revoke])),
      capCase(
        name(
          'ROW 4: an unloadable log fails the check CLOSED rather than answering "nobody is revoked"',
        ),
        invocation(delegate.id, did, [cap]),
        { controllerLogs: {} },
      ),
    )
    const device = key(44)
    const long = device.id
    const short = normalizeDID(long)
    const row5 = name('ROW 5 (evasion attempt): peer:4 long/short spelling asymmetry')
    cases.push(
      capCase(
        `${row5} (a)`,
        invocation(device.id, did, [await mintFor(long)]),
        logs([inception, await revokeOf(short)]),
      ),
      capCase(
        `${row5} (b)`,
        invocation(device.id, did, [await mintFor(short)]),
        logs([inception, await revokeOf(long)]),
      ),
    )
  }

  const name = (test: string) => `unit: controller-deny: ${test}`
  {
    const prefix = 'a capability whose audience the profile has revoked'
    const cap = await mintFor(delegate.id)
    const allowed = await mintFor(bystander.id)
    const revoke = await revokeOf(delegate.id)
    const revoked = logs([inception, revoke])
    const folded = await foldLog({ did, input: { chain: [inception, revoke], events: [] } })
    if (!folded.ok) throw new Error('fixture')
    const state = folded.states[1]
    if (state == null) throw new Error('fixture')
    const carried = await createRotate({
      seed,
      profile: 0,
      did,
      prior: revoke.event,
      snapshot: snapshotOf({ state }),
    })
    const reset = await createReset({ seed, profile: 0, gen: 1 })
    const resetLog: Array<SignedEvent> = [inception, revoke, reset]
    const regranted = await mintFor(
      delegate.id,
      await createControllerIdentity({ seed, profile: 0, log: { chain: resetLog, events: [] } }),
    )
    const backdated = await jwt(controller, {
      sub: did,
      aud: delegate.id,
      act: 'write',
      res: 'doc/1',
      iat: T - HOUR,
      exp: T + HOUR,
    })
    cases.push(
      capCase(
        name(`${prefix} verifies before the revoke and is rejected after it (before)`),
        invocation(delegate.id, did, [cap]),
        base,
      ),
      capCase(
        name(`${prefix} verifies before the revoke and is rejected after it (after)`),
        invocation(delegate.id, did, [cap]),
        revoked,
      ),
      capCase(
        name(`${prefix} a capability to an audience that was not revoked still verifies (denied)`),
        invocation(delegate.id, did, [cap]),
        revoked,
      ),
      capCase(
        name(`${prefix} a capability to an audience that was not revoked still verifies (allowed)`),
        invocation(bystander.id, did, [allowed]),
        revoked,
      ),
      capCase(
        name(`${prefix} the denial survives a rotation that carries the state forward`),
        invocation(delegate.id, did, [cap]),
        logs([inception, revoke, carried]),
      ),
      capCase(
        name(`${prefix} a snapshot leaving it out clears it`),
        invocation(delegate.id, did, [cap]),
        logs([inception, revoke, await settle(revoke.event, [])]),
      ),
      capCase(
        name(`${prefix} a reset clears it, and the profile can grant the same device again`),
        invocation(delegate.id, did, [regranted]),
        logs(resetLog),
      ),
      capCase(
        name(`${prefix} the denial applies at the head, not at the position the capability names`),
        invocation(delegate.id, did, [backdated]),
        revoked,
      ),
    )
    const peer = await peer4(45)
    const peerCap = await jwt(controller, {
      sub: did,
      aud: peer.longForm,
      act: 'write',
      res: 'doc/1',
      exp: T + HOUR,
    })
    const test = name(`${prefix} a did:peer:4 audience is denied under either spelling of its DID`)
    cases.push(
      capCase(`${test} (control)`, invocation(peer.longForm, did, [peerCap]), base),
      capCase(
        `${test} (short-form denial)`,
        invocation(peer.longForm, did, [peerCap]),
        logs([inception, await revokeOf(peer.id)]),
      ),
      capCase(
        `${test} (long-form denial)`,
        invocation(peer.longForm, did, [peerCap]),
        logs([inception, await revokeOf(peer.longForm)]),
      ),
    )
  }
  const revoked = logs([inception, await revokeOf(delegate.id)])
  {
    const test = name(
      'a payload whose `sub` or `aud` is not a string is answered rather than crashing the deny check',
    )
    const base = { act: 'write', res: 'doc/1' }
    cases.push(
      capCase(`${test} (sub)`, { iss: 42, sub: 42, aud: delegate.id, ...base }, revoked),
      capCase(`${test} (aud)`, { iss: did, sub: did, aud: 42, ...base }, revoked),
      capCase(`${test} (control)`, { iss: did, sub: did, aud: delegate.id, ...base }, revoked),
    )
  }
  {
    const manager = key(46)
    const rootCap = await jwt(controller, {
      sub: did,
      aud: manager.id,
      act: 'write',
      res: '*',
      exp: T + HOUR,
    })
    const leaf = await jwt(manager, {
      sub: did,
      aud: delegate.id,
      act: 'write',
      res: 'doc/1',
      exp: T + 1800,
      cap: [rootCap],
    })
    const test = name(
      'a revoked link in a delegation chain denies the leaf even when the leaf audience is not revoked',
    )
    cases.push(
      capCase(`${test} (control)`, invocation(delegate.id, did, [leaf, rootCap]), base),
      capCase(
        `${test} (manager revoked)`,
        invocation(delegate.id, did, [leaf, rootCap]),
        logs([inception, await revokeOf(manager.id)]),
      ),
    )
  }
  {
    const prefix = 'a capability presented directly, without an invocation'
    const revoke = { act: 'revoke', res: 'doc/1' }
    const presented = await jwt(controller, {
      sub: did,
      aud: delegate.id,
      act: 'revoke',
      res: '*',
      exp: T + HOUR,
    })
    cases.push(
      capCase(
        name(`${prefix} is rejected once its audience is revoked (before)`),
        payloadOf(presented),
        base,
        revoke,
      ),
      capCase(
        name(`${prefix} is rejected once its audience is revoked (after)`),
        payloadOf(presented),
        revoked,
        revoke,
      ),
    )
    const manager = key(47)
    const rootCap = await jwt(controller, {
      sub: did,
      aud: manager.id,
      act: 'revoke',
      res: '*',
      exp: T + HOUR,
    })
    const leafOf = async (res: string) => {
      return payloadOf(
        await jwt(manager, {
          sub: did,
          aud: delegate.id,
          act: 'revoke',
          res,
          exp: T + 1800,
          cap: [rootCap],
        }),
      )
    }
    const wide = await leafOf('*')
    const narrow = await leafOf('doc/1')
    const delegated = name(`${prefix} a delegated one is rejected once its own audience is revoked`)
    cases.push(
      capCase(`${delegated} (control)`, wide, base, revoke),
      capCase(
        `${delegated} (manager revoked)`,
        wide,
        logs([inception, await revokeOf(manager.id)]),
        revoke,
      ),
      capCase(`${delegated} (delegate revoked)`, wide, revoked, revoke),
      capCase(
        name(
          `${prefix} a delegated one grants only what it names, not what its parent named (named)`,
        ),
        narrow,
        base,
        revoke,
      ),
      capCase(
        name(
          `${prefix} a delegated one grants only what it names, not what its parent named (other)`,
        ),
        narrow,
        base,
        { act: 'revoke', res: 'doc/2' },
      ),
    )
  }
  {
    const test = name(
      'what the deny lookup costs a caller-supplied chain an over-long chain throws the depth error before any deny set is folded',
    )
    const cap = await mintFor(delegate.id)
    const overlong = Array.from({ length: 44 }, () => 'not.a.token')
    cases.push(
      capCase(`${test} (over-long)`, invocation(delegate.id, did, [cap, ...overlong]), base),
      capCase(`${test} (within the bound)`, invocation(delegate.id, did, [cap]), base),
    )
  }
  {
    const prefix = 'a deny set nothing could answer for'
    const payload = {
      iss: did,
      sub: did,
      aud: delegate.id,
      act: 'write',
      res: 'doc/1',
      exp: T + HOUR,
    }
    const selfIssued = key(48)
    cases.push(
      capCase(
        name(
          `${prefix} a did:kokuin subject with no registry is refused rather than waved through (registry)`,
        ),
        payload,
        revoked,
      ),
      capCase(
        name(
          `${prefix} a did:kokuin subject with no registry is refused rather than waved through (no registry)`,
        ),
        payload,
      ),
      capCase(name(`${prefix} CONTROL — a subject that carries its own keys needs no registry`), {
        iss: selfIssued.id,
        sub: selfIssued.id,
        aud: delegate.id,
        act: 'write',
        res: 'doc/1',
        exp: T + HOUR,
      }),
    )
  }
  {
    const first = inception.event.k[0]
    if (first == null) throw new Error('fixture')
    const { longForm, shortForm } = encodePeer4({
      '@context': ['https://www.w3.org/ns/did/v1'],
      verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase: first }],
      authentication: ['#key-0'],
    })
    for (const { spelling, denied, aud } of [
      { spelling: 'long', denied: longForm, aud: shortForm },
      { spelling: 'short', denied: shortForm, aud: longForm },
    ]) {
      const capability = await jwt(controller, {
        sub: did,
        aud,
        act: 'write',
        res: 'doc/1',
        exp: T + HOUR,
      })
      const test = name(
        `canonical peer:4 audience revocation refuses a ${spelling}-form denial with the other audience spelling`,
      )
      cases.push(
        capCase(`${test} (before)`, invocation(aud, did, [capability]), base),
        capCase(
          `${test} (after)`,
          invocation(aud, did, [capability]),
          logs([inception, await revokeOf(denied)]),
        ),
      )
    }
  }
  return cases
}

async function unitPeer4Cases(): Promise<Array<Case>> {
  const name = (test: string) => `unit: delegation-peer4: Gate 2 — peer4 delegation matrix ${test}`
  const cases: Array<Case> = []
  const signed = async (signer: MultiKeyIdentity, payload: Fields, embedLongForm: boolean) => {
    return stringifyToken(await signer.signToken({ payload, embedLongForm }))
  }
  {
    const [alice, bob] = [await peer4(150), await peer4(151)]
    const aToB = await signed(
      alice,
      { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      true,
    )
    const leaf = await signed(bob, { sub: alice.id, prc: 'foo', cap: [aToB] }, false)
    cases.push(
      capCase(
        name('2a: root long-form, leaf short-form, single hop verifies'),
        payloadOf(leaf),
        { cache: [] },
        {
          act: 'foo',
          res: alice.id,
        },
      ),
    )
  }
  {
    const [alice, bob] = [await peer4(152), await peer4(153)]
    const aToB = await signed(
      alice,
      { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      false,
    )
    const leaf = await signed(bob, { sub: alice.id, prc: 'foo', cap: [aToB] }, true)
    cases.push(
      capCase(
        name('2b: root short-form (pre-cached), leaf long-form, single hop verifies'),
        payloadOf(leaf),
        { cache: [alice.longForm] },
        { act: 'foo', res: alice.id },
      ),
    )
  }
  {
    const [alice, bob, carol] = [await peer4(154), await peer4(155), await peer4(156)]
    const aToB = await signed(
      alice,
      { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      true,
    )
    const bToC = await signed(
      bob,
      { sub: alice.id, aud: carol.id, act: 'foo', res: alice.id },
      true,
    )
    const leaf = await signed(carol, { sub: alice.id, prc: 'foo', cap: [bToC, aToB] }, true)
    cases.push(
      capCase(
        name('2c: 3-hop chain with mixed forms verifies and populates cache transitively'),
        payloadOf(leaf),
        { cache: [] },
        { act: 'foo', res: alice.id },
      ),
    )
  }
  {
    const [alice, bob] = [key(157), key(158)]
    const aToB = await jwt(alice, { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id })
    const leaf = await jwt(bob, { sub: alice.id, prc: 'foo', cap: [aToB] })
    cases.push(
      capCase(
        name('2e: did:key delegation still works (regression)'),
        payloadOf(leaf),
        {},
        {
          act: 'foo',
          res: alice.id,
        },
      ),
    )
  }
  {
    const alice = await peer4(159)
    const cap = await signed(alice, { sub: alice.id, act: 'foo', res: alice.id }, true)
    cases.push(
      capCase(
        name(
          '2f: capability token with iss=long, sub=short of same peer4 identity short-circuits self-issued',
        ),
        payloadOf(cap),
        {},
        { act: 'foo', res: alice.id },
      ),
    )
    const bob = await peer4(160)
    cases.push(
      capCase(
        name('2f: payload with iss=alice, sub=bob (different identities) does NOT short-circuit'),
        { iss: alice.id, sub: bob.id },
        {},
        { act: 'foo', res: alice.id },
      ),
    )
  }
  return cases
}

async function unitMemberCases(): Promise<Array<Case>> {
  const name = (test: string) => `unit: member-grant: member-issued grants ${test}`
  const cases: Array<Case> = []
  const seed = new Uint8Array(32).fill(71)
  const profile = 0
  const icp = await createInception({ seed, profile })
  const did = didFromInception(icp.event)
  const root: EpochSigner = { root: { seed, profile } }
  const lease = T + 30 * 86_400
  const head = await headOf(did, { chain: [icp], events: [] })
  const memberOf = (fill: number, form: 'key' | 'peer' = 'key'): Member => {
    const privateKey = new Uint8Array(32).fill(fill)
    const plain = createSigningIdentity({ privateKey })
    const encoded = encodeKey({ publicKey: plain.publicKey, alg: 'EdDSA' })
    if (form === 'key') {
      return { signer: plain, key: encoded, did: plain.id }
    }
    const long = peerDID(encoded)
    return {
      signer: createSigningIdentityForDID({ id: long, privateKey }),
      key: encoded,
      did: long,
    }
  }
  const addOf = async (member: Member): Promise<SignedEvent<EpochEvent>> => {
    return await createAdd({
      seed,
      profile,
      did,
      head,
      parents: [head.epoch],
      member: { did: member.did, key: member.key, lease },
    })
  }
  const m = memberOf(51)
  const added = await addOf(m)
  const add = digestOf(added.event)
  const peer = memberOf(52, 'peer')
  const peerAdded = await addOf(peer)
  const peerAdd = digestOf(peerAdded.event)
  const edge = key(61)
  const third = key(62)
  const stranger = memberOf(63)
  const logOf = (
    events: Array<SignedEvent<EpochEvent>>,
    chain: Array<SignedEvent> = [icp],
  ): Fields => {
    return { controllerLogs: logsOf(did, chain, events) }
  }
  const base = logOf([added, peerAdded])
  const claims = (overrides: Fields = {}): Fields => {
    return {
      sub: did,
      aud: edge.id,
      act: 'write',
      res: 'doc/*',
      iat: T - 60,
      exp: T + HOUR,
      mbr: { add, g: 0 },
      ...overrides,
    }
  }
  const grant = async (overrides: Fields = {}, signer = m.signer) =>
    await jwt(signer, claims(overrides))
  const both = (label: string, raw: string, options: Fields = base, holder = edge): Array<Case> => {
    return [
      capCase(`${label} (direct)`, payloadOf(raw), options),
      capCase(`${label} (chain root)`, invocation(holder.id, did, [raw]), options),
    ]
  }

  {
    const test = name(
      'a member grant within its lease and 12 hours verifies, directly and as a chain root',
    )
    const byM = await grant()
    const byPeer = await grant({ mbr: { add: peerAdd, g: 0 } }, peer.signer)
    cases.push(
      ...both(`${test} (did:key)`, byM),
      chainCase(`${test} (did:key, checkDelegationChain)`, payloadOf(byM), [], base),
      ...both(`${test} (did:peer:4)`, byPeer),
      chainCase(`${test} (did:peer:4, checkDelegationChain)`, payloadOf(byPeer), [], base),
      ...both(`${test} (longest)`, await grant({ iat: T - 60, exp: T - 60 + 43_200 })),
    )
  }
  {
    const raw = await grant({ res: 'doc/2' })
    cases.push(...both(name('the presented grant must cover the request'), raw))
  }
  cases.push(
    ...both(
      name('a non-subject root without mbr is still refused as before'),
      await grant({ mbr: undefined }),
    ),
  )
  {
    const malformed: Array<unknown> = [
      'member',
      { add: 1, g: 0 },
      { add: '', g: 0 },
      { add, g: -1 },
      { add, g: 0.5 },
      { add, g: '0' },
      { add },
      { add, g: 0, by: 'root' },
    ]
    for (const [index, mbr] of malformed.entries()) {
      cases.push(
        ...both(name(`a malformed mbr claim is refused (#${index})`), await grant({ mbr })),
      )
    }
    cases.push(...both(name('a malformed mbr claim is refused (null)'), await grant({ mbr: null })))
  }
  {
    const test = name('a member grant past the issuer lease is refused')
    const atLease = { ...base, atTime: lease - HOUR }
    const pastLease = await grant({ iat: lease - HOUR, exp: lease + 1 })
    const renewed = {
      ...logOf([
        added,
        peerAdded,
        await createRenew({ signer: root, did, head, parents: [add], add, lease: lease + HOUR }),
      ]),
      atTime: lease - HOUR,
    }
    cases.push(
      ...both(`${test} (past)`, pastLease, atLease),
      ...both(`${test} (on the lease)`, await grant({ iat: lease - HOUR, exp: lease }), atLease),
      ...both(`${test} (no exp)`, await grant({ exp: undefined })),
      ...both(`${test} (renewed)`, pastLease, renewed),
    )
  }
  {
    const test = name(
      'a member grant longer than 12 hours is refused, and the limit is configurable',
    )
    const tooLong = await grant({ iat: T - 60, exp: T - 60 + 43_200 + 1 })
    cases.push(
      ...both(`${test} (default)`, tooLong),
      ...both(`${test} (wider)`, tooLong, { ...base, maxMemberGrantLifetime: 86_400 }),
      ...both(`${test} (narrower)`, await grant(), { ...base, maxMemberGrantLifetime: 1800 }),
      ...both(`${test} (within the narrower)`, await grant({ exp: T + 1740 }), {
        ...base,
        maxMemberGrantLifetime: 1800,
      }),
    )
  }
  {
    const test = name('a member grant with no iat, or iat in the future, is refused')
    const future = await grant({ iat: T + 60, exp: T + HOUR })
    cases.push(
      ...both(`${test} (no iat)`, await grant({ iat: undefined })),
      capCase(`${test} (future, direct)`, payloadOf(future), base),
      chainCase(`${test} (future, checkDelegationChain)`, payloadOf(future), [], base),
      capCase(`${test} (future, chain root)`, invocation(edge.id, did, [future]), base),
    )
  }
  {
    const test = name('a member grant is held to its own time claims')
    const rows: Array<[string, Fields]> = [
      ['expired', { iat: T - 7200, exp: T - 60 }],
      ['not yet valid', { nbf: T + 60 }],
    ]
    for (const [label, overrides] of rows) {
      const raw = payloadOf(await grant(overrides))
      cases.push(
        capCase(`${test} (${label})`, raw, base),
        chainCase(`${test} (${label}, checkDelegationChain)`, raw, [], base),
      )
    }
  }
  {
    const test = name(
      'a grant from a removed member, a denied member, or a previous generation is refused',
    )
    const removed = await createRemove({ signer: root, did, head, parents: [add], add })
    const revoke = async (target: string) =>
      await createRevoke({ signer: root, did, head, parents: [add], target })
    const reset = await createReset({
      seed,
      profile,
      gen: 1,
      snapshot: { members: [{ did: m.did, key: m.key, add, lease: lease }], deny: [] },
    })
    const carried = logOf([], [icp, reset])
    const logs: Array<[string, Fields]> = [
      ['removed', logOf([added, removed])],
      ['denied by DID', logOf([added, await revoke(m.did)])],
      ['denied by key', logOf([added, await revoke(keyTarget(m.key))])],
      ['never added', logOf([peerAdded])],
      ['reset carrying the member', carried],
    ]
    const raw = await grant()
    for (const [label, options] of logs) {
      cases.push(...both(`${test} (${label})`, raw, options))
    }
    cases.push(
      ...both(
        `${test} (generation 1 after the reset)`,
        await grant({ mbr: { add, g: 1 } }),
        carried,
      ),
    )
    cases.push(
      ...both(
        `${test} (another member's incarnation)`,
        await grant({ mbr: { add: peerAdd, g: 0 } }),
      ),
      ...both(`${test} (a generation the head is not at)`, await grant({ mbr: { add, g: 1 } })),
    )
  }
  cases.push(
    capCase(
      name('a grant is refused when the subject has no member resolver (no registry)'),
      payloadOf(await grant()),
    ),
  )
  {
    const test = name('a grant signed by a did:peer:4 that is not the pinned key is refused')
    const mbr = { add: peerAdd, g: 0 }
    const attacker = memberOf(64)
    const attackerLong = peerDID(attacker.key)
    const forged = asPeerDID(
      `${getPeer4ShortForm(peer.did)}${attackerLong.slice(getPeer4ShortForm(attackerLong).length)}`,
    )
    const forgery = await grant(
      { mbr },
      createSigningIdentityForDID({ id: forged, privateKey: new Uint8Array(32).fill(64) }),
    )
    const short = asPeerDID(getPeer4ShortForm(peer.did))
    const shortGrant = await grant(
      { mbr },
      createSigningIdentityForDID({ id: short, privateKey: new Uint8Array(32).fill(52) }),
    )
    const cached = { ...base, cache: [peer.did] }
    const impostor = createSigningIdentityForDID({
      id: m.signer.id,
      privateKey: new Uint8Array(32).fill(64),
    })
    cases.push(
      capCase(`${test} (forged, direct)`, payloadOf(forgery), base),
      chainCase(`${test} (forged, checkDelegationChain)`, payloadOf(forgery), [], base),
      capCase(`${test} (forged, chain root)`, invocation(edge.id, did, [forgery]), base),
      capCase(`${test} (short form, direct)`, payloadOf(shortGrant), cached),
      capCase(`${test} (short form, chain root)`, invocation(edge.id, did, [shortGrant]), cached),
      ...both(`${test} (control)`, await grant({ mbr }, peer.signer)),
      capCase(
        `${test} (did:key impostor)`,
        invocation(edge.id, did, [await grant({}, impostor)]),
        base,
      ),
      ...both(`${test} (stranger)`, await grant({}, stranger.signer)),
    )
  }
  {
    const denied = logOf([
      added,
      await createRevoke({ signer: root, did, head, parents: [add], target: edge.id }),
    ])
    cases.push(
      ...both(
        name('a grant whose audience the controller denied is refused'),
        await grant(),
        denied,
      ),
    )
  }
  {
    const test = name(
      'an edge holder may delegate a member grant further under the existing chain rules',
    )
    const parent = await grant()
    const childOf = async (overrides: Fields = {}): Promise<string> => {
      return await jwt(edge, {
        sub: did,
        aud: third.id,
        act: 'write',
        res: 'doc/1',
        exp: T + 1800,
        ...overrides,
      })
    }
    const child = await childOf()
    const chainOf = (leaf: string) => invocation(third.id, did, [leaf, parent])
    cases.push(
      capCase(`${test} (child)`, chainOf(child), base),
      capCase(`${test} (wider)`, chainOf(await childOf({ act: ['write', 'admin'] })), base),
      capCase(`${test} (outliving)`, chainOf(await childOf({ exp: T + 7200 })), base),
    )
    for (const target of [edge, third]) {
      const log = logOf([
        added,
        await createRevoke({ signer: root, did, head, parents: [add], target: target.id }),
      ])
      cases.push(
        capCase(`${test} (${target === edge ? 'edge' : 'third'} denied)`, chainOf(child), log),
      )
    }
    const usurped = await jwt(edge, claims({ aud: third.id }))
    cases.push(...both(`${test} (usurped)`, usurped, base, third))
  }
  return cases
}

async function unitOwnCases(): Promise<Array<Case>> {
  const cases: Array<Case> = []
  {
    const name = (test: string) =>
      `unit: own-denied-key-reach: a key the profile has revoked ${test}`
    const seed = new Uint8Array(32).fill(53)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = inception.event.k[0]
    if (leaked == null) throw new Error('fixture')
    const rotated: Array<SignedEvent> = [inception, rotate]
    const revoked: Array<SignedEvent> = [
      inception,
      rotate,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: rotate.event,
        snapshot: { members: [], deny: [keyTarget(leaked)] },
      }),
    ]
    const thief = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: rotated, events: [] },
    })
    const holder = key(61)
    const mint = async (signer: SigningIdentity, jti?: string) => {
      return await jwt(signer, {
        sub: did,
        aud: holder.id,
        act: 'write',
        res: 'doc/1',
        exp: T + HOUR,
        jti,
      })
    }
    const row3 = name('ROW 3 — checkCapability: the chain link signed by it is refused')
    cases.push(
      capCase(`${row3} (stolen)`, invocation(holder.id, did, [await mint(thief)]), {
        controllerLogs: logsOf(did, revoked),
      }),
      capCase(`${row3} (honest)`, invocation(holder.id, did, [await mint(owner)]), {
        controllerLogs: logsOf(did, revoked),
      }),
    )
    const raw = await mint(owner, 'grant-1')
    const record = filed(await revocation(thief, 'grant-1'), 'grant-1', did)
    const test = name('a revocation record the denied key signed keeps revoking')
    cases.push(
      capCase(`${test} (before)`, invocation(holder.id, did, [raw]), {
        controllerLogs: logsOf(did, rotated),
        revocations: [record],
      }),
      capCase(`${test} (after)`, invocation(holder.id, did, [raw]), {
        controllerLogs: logsOf(did, revoked),
        revocations: [record],
      }),
    )

    const trName = (test: string) => `unit: token-revoked-error: TokenRevokedError ${test}`
    const issuer = key(7)
    const tokenHolder = key(8)
    const capability = await jwt(issuer, {
      sub: issuer.id,
      aud: tokenHolder.id,
      act: 'write',
      res: 'doc/1',
      exp: T + HOUR,
      jti: 'grant-1',
    })
    const ownerCap = await jwt(
      await createControllerIdentity({ seed, profile: 0, log: { chain: revoked, events: [] } }),
      { sub: did, aud: holder.id, act: 'write', res: 'doc/1', exp: T + HOUR, jti: 'grant-1' },
    )
    cases.push(
      revocationCase(
        trName('verified path: a revoked capability is refused with a branded error'),
        capability,
        [filed(await revocation(issuer, 'grant-1'), 'grant-1', issuer.id)],
      ),
      revocationCase(
        trName(
          'denied-key path: the refusal is branded and carries the resolution failure as cause',
        ),
        ownerCap,
        [record],
        { controllerLogs: logsOf(did, revoked) },
      ),
    )
  }
  {
    const name = (test: string) =>
      `unit: own-historic-mint: a rotated-away authority key, at the capability path ${test}`
    const seed = new Uint8Array(32).fill(31)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const stolen = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const thiefDevice = key(32)
    const raw = await jwt(stolen, {
      sub: did,
      aud: thiefDevice.id,
      act: '*',
      res: '*',
      exp: T + HOUR,
    })
    const leaked = inception.event.k[0]
    if (leaked == null) throw new Error('fixture')
    const remedied: Array<SignedEvent> = [
      inception,
      rotate,
      await createRotate({
        seed,
        profile: 0,
        did,
        prior: rotate.event,
        snapshot: { members: [], deny: [keyTarget(leaked)] },
      }),
    ]
    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: remedied, events: [] },
    })
    const honestDevice = key(33)
    const honest = await jwt(owner, {
      sub: did,
      aud: honestDevice.id,
      act: '*',
      res: '*',
      exp: T + HOUR,
    })
    const permission = { act: 'revoke', res: 'did:kokuin:zSomeoneElse' }
    const test = name('can it mint a fresh capability granting itself everything?')
    cases.push(
      capCase(
        `${test} (rotate only)`,
        invocation(thiefDevice.id, did, [raw]),
        { controllerLogs: logsOf(did, [inception, rotate]) },
        permission,
      ),
      capCase(
        `${test} (after the key revoke)`,
        invocation(thiefDevice.id, did, [raw]),
        { controllerLogs: logsOf(did, remedied) },
        permission,
      ),
      capCase(
        `${test} (honest control)`,
        invocation(honestDevice.id, did, [honest]),
        { controllerLogs: logsOf(did, remedied) },
        permission,
      ),
    )
  }
  {
    const name = (test: string) =>
      `unit: own-k3-attenuation: attenuation at the last hop (independent reproduction) ${test}`
    const [profile, manager, device] = [key(34), key(35), key(36)]
    const parent = await jwt(profile, { sub: profile.id, aud: manager.id, act: '*', res: '*' })
    const narrow = await jwt(manager, {
      sub: profile.id,
      aud: device.id,
      act: 'read',
      res: 'doc:A',
      cap: parent,
    })
    const test = name('a narrowed sub-capability cannot wield the parent wildcard grant')
    cases.push(
      capCase(
        `${test} (revoke)`,
        payloadOf(narrow),
        {},
        { act: 'revoke', res: 'did:kokuin:zVictim' },
      ),
      capCase(`${test} (read)`, payloadOf(narrow), {}, { act: 'read', res: 'doc:A' }),
    )
  }
  {
    const name = (test: string) =>
      `unit: own-key-denial-check: key revocation, independently ${test}`
    const seed = new Uint8Array(32).fill(41)
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: inception.event,
      snapshot: { members: [], deny: [] },
    })
    const leakedKey = inception.event.k[0]
    if (leakedKey == null) throw new Error('fixture')
    const revoke = await createRotate({
      seed,
      profile: 0,
      did,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leakedKey)] },
    })
    const before = { controllerLogs: logsOf(did, [inception, rotate]) }
    const after = { controllerLogs: logsOf(did, [inception, rotate, revoke]) }
    const leaked = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception], events: [] },
    })
    const live = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate], events: [] },
    })
    const current = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [inception, rotate, revoke], events: [] },
    })

    const thief = key(42)
    const good = key(43)
    const stolen = await jwt(leaked, { sub: did, aud: thief.id, act: '*', res: '*', exp: T + HOUR })
    const honest = await jwt(current, { sub: did, aud: good.id, act: '*', res: '*', exp: T + HOUR })
    const revokePermission = { act: 'revoke', res: 'did:kokuin:zAnyone' }
    const first = name('the denial stops the leaked key and leaves the live key working')
    cases.push(
      capCase(`${first} (stolen)`, invocation(thief.id, did, [stolen]), after, revokePermission),
      capCase(`${first} (honest)`, invocation(good.id, did, [honest]), after, revokePermission),
    )

    const holder = key(44)
    const grantBy = async (signer: SigningIdentity, res: string, jti: string) => {
      return await jwt(signer, { sub: did, aud: holder.id, act: 'read', res, exp: T + HOUR, jti })
    }
    const second = name('what denying a key does to the revocation records it had already signed')
    const grant1 = await grantBy(leaked, 'doc:A', 'grant-1')
    const record1 = filed(await revocation(leaked, 'grant-1'), 'grant-1', did)
    cases.push(
      capCase(
        `${second} (before)`,
        invocation(holder.id, did, [grant1]),
        { ...before, revocations: [record1] },
        {
          act: 'read',
          res: 'doc:A',
        },
      ),
      capCase(
        `${second} (after)`,
        invocation(holder.id, did, [grant1]),
        { ...after, revocations: [record1] },
        {
          act: 'read',
          res: 'doc:A',
        },
      ),
    )
    const third = name('a LIVE-key grant, revoked by a record the denied key signed')
    const grant2 = await grantBy(live, 'doc:B', 'grant-2')
    const record2 = filed(await revocation(leaked, 'grant-2'), 'grant-2', did)
    cases.push(
      capCase(
        `${third} (before)`,
        invocation(holder.id, did, [grant2]),
        { ...before, revocations: [record2] },
        {
          act: 'read',
          res: 'doc:B',
        },
      ),
      capCase(
        `${third} (after)`,
        invocation(holder.id, did, [grant2]),
        { ...after, revocations: [record2] },
        {
          act: 'read',
          res: 'doc:B',
        },
      ),
    )
    const grant3 = await grantBy(current, 'doc:C', 'grant-3')
    const impostor = createSigningIdentityForDID({
      id: did,
      privateKey: new Uint8Array(32).fill(45),
    })
    const planted = filed(await revocation(impostor, 'grant-3'), 'grant-3', did)
    cases.push(
      capCase(
        name('CONTROL — a record naming a key the log never published is still ignored'),
        invocation(holder.id, did, [grant3]),
        { ...after, revocations: [planted] },
        { act: 'read', res: 'doc:C' },
      ),
    )
  }
  return cases
}

async function unitRegistryCases(): Promise<Array<Case>> {
  // Rebuilt on a real did:kokuin log where the original uses a hand-built single-key resolver.
  const name = (test: string) => `unit: method-registry: DelegationChainOptions.methods ${test}`
  const cases: Array<Case> = []
  const seed = new Uint8Array(32).fill(21)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const root = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  const registry = { controllerLogs: logsOf(did, [inception]) }
  const [manager, device] = [key(22), key(23)]
  const permission = { act: 'foo', res: 'bar' }
  {
    const rootToDevice = await jwt(root, { sub: did, aud: device.id, act: 'foo', res: 'bar' })
    const leaf = await jwt(device, { sub: did, prc: 'foo', cap: [rootToDevice] })
    const test = name('checkCapability resolves a leaf capability issued by a registry-only DID')
    cases.push(
      capCase(`${test} (registry)`, payloadOf(leaf), registry, permission),
      capCase(`${test} (no registry)`, payloadOf(leaf), {}, permission),
    )
  }
  const rootToManager = await jwt(root, { sub: did, aud: manager.id, act: 'foo', res: 'bar' })
  const managerToDevice = await jwt(manager, { sub: did, aud: device.id, act: 'foo', res: 'bar' })
  {
    const test = name('checkDelegationChain resolves a registry-only DID deeper in the chain')
    cases.push(
      chainCase(`${test} (registry)`, payloadOf(managerToDevice), [rootToManager], registry),
      chainCase(`${test} (no registry)`, payloadOf(managerToDevice), [rootToManager]),
    )
  }
  {
    const leaf = await jwt(device, { sub: did, prc: 'foo', cap: [managerToDevice, rootToManager] })
    const test = name('checkCapability forwards the registry to every link, not just the leaf')
    cases.push(
      capCase(`${test} (registry)`, payloadOf(leaf), registry, permission),
      capCase(`${test} (no registry)`, payloadOf(leaf), {}, permission),
    )
  }
  return cases
}

async function unitRevocationCases(): Promise<Array<Case>> {
  const name = (test: string) => `unit: revocation: revocation ${test}`
  const cases: Array<Case> = []
  const capOf = async (
    signer: SigningIdentity,
    jti: string,
    aud = 'did:key:bob',
  ): Promise<string> => {
    return await jwt(signer, { sub: signer.id, aud, act: '*', res: '*', jti })
  }
  {
    const signer = key(170)
    const cap = await capOf(signer, 'cap-1')
    cases.push(revocationCase(name('checker passes for non-revoked token'), cap, []))
    const revoked = await capOf(signer, 'cap-revoked')
    cases.push(
      revocationCase(name('checker rejects a token revoked by its own issuer'), revoked, [
        filed(await revocation(signer, 'cap-revoked'), 'cap-revoked', signer.id),
      ]),
    )
  }
  {
    const [issuer, attacker] = [key(171), key(172)]
    const cap = await capOf(issuer, 'cap-target')
    cases.push(
      revocationCase(
        name('a revocation signed by a different issuer does not revoke the token'),
        cap,
        [filed(await revocation(attacker, 'cap-target'), 'cap-target', attacker.id)],
      ),
    )
  }
  {
    const [issuer, holder] = [key(173), key(174)]
    const cap = await capOf(issuer, 'cap-squatted', holder.id)
    const genuine = filed(await revocation(issuer, 'cap-squatted'), 'cap-squatted', issuer.id)
    const foreign = filed(await revocation(holder, 'cap-squatted'), 'cap-squatted', holder.id)
    const test = name(
      'a foreign-issuer record for the same jti does not displace the real revocation',
    )
    // The backend answers the exact (jti, issuer) pair, so the order the records are filed in
    // cannot matter: one case.
    cases.push(revocationCase(test, cap, [foreign, genuine]))
  }
  {
    const issuer = key(175)
    const cap = await capOf(issuer, 'cap-forged')
    const forged = resigned(await revocation(issuer, 'cap-forged'), 'AAAA')
    cases.push(
      revocationCase(
        name('checker re-verifies and ignores a forged record from an untrusting backend'),
        cap,
        [filed(forged, 'cap-forged', issuer.id)],
      ),
    )
  }
  {
    const [root, device] = [key(194), key(195)]
    const delegation = await jwt(root, {
      sub: root.id,
      aud: device.id,
      act: '*',
      res: '*',
      jti: 'delegation-1',
    })
    const sub = await jwt(device, {
      sub: root.id,
      aud: 'did:key:service',
      act: 'read',
      res: 'data/*',
      jti: 'sub-delegation-1',
    })
    const test = name('checker integrates with checkDelegationChain')
    cases.push(
      chainCase(`${test} (before)`, payloadOf(sub), [delegation], { revocations: [] }),
      chainCase(`${test} (after)`, payloadOf(sub), [delegation], {
        revocations: [filed(await revocation(root, 'delegation-1'), 'delegation-1', root.id)],
      }),
    )
  }
  const twoKeys = async (fill: number): Promise<MultiKeyIdentity> => {
    return await createIdentity({
      keys: [
        { purpose: 'sig', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(fill) },
        { purpose: 'kem', alg: 'X25519', privateKey: new Uint8Array(32).fill(fill + 1) },
      ],
    })
  }
  {
    const signer = await twoKeys(176)
    const record = await revocation(signer, 'cap-peer4')
    const cap = await capOf(signer, 'cap-peer4')
    cases.push(
      revocationCase(
        name('a did:peer:4 signer produces a revocation record a cold verifier can check'),
        cap,
        [filed(record, 'cap-peer4', signer.id)],
      ),
    )
  }
  const shortFormRecord = async (signer: MultiKeyIdentity, jti: string): Promise<Revocation> => {
    const record = stringifyToken(
      await signer.signToken({ payload: { jti, rev: true, iat: T }, embedLongForm: false }),
    )
    return filed(record, jti, signer.id)
  }
  {
    const signer = await twoKeys(178)
    const cap = await capOf(signer, 'cap-shortform')
    const record = await shortFormRecord(signer, 'cap-shortform')
    const test = name('a short-form did:peer:4 record revokes when the checker is given a resolver')
    cases.push(
      revocationCase(`${test} (resolver)`, cap, [record], {
        peerResolver: { [signer.id]: signer.longForm },
      }),
      revocationCase(`${test} (blind)`, cap, [record]),
    )
  }
  {
    const signer = await twoKeys(180)
    const cap = await capOf(signer, 'cap-cached')
    const record = await shortFormRecord(signer, 'cap-cached')
    const test = name(
      'a short-form did:peer:4 record revokes when resolution comes only from the cache',
    )
    cases.push(
      revocationCase(`${test} (cache)`, cap, [record], { cache: [signer.longForm] }),
      revocationCase(`${test} (empty cache)`, cap, [record], { cache: [] }),
    )
  }
  {
    const signer = await twoKeys(182)
    const other = await twoKeys(184)
    const cap = await capOf(signer, 'cap-mismatch')
    const record = await shortFormRecord(signer, 'cap-mismatch')
    cases.push(
      revocationCase(
        name('a resolver answering with a mismatched doc denies rather than silently passing'),
        cap,
        [record],
        { peerResolver: { [signer.id]: other.longForm } },
      ),
    )
  }

  // The did:kokuin cases, rebuilt on a real log where the original uses a hand-built resolver.
  const seed = new Uint8Array(32).fill(186)
  const inception = await createInception({ seed, profile: 0 })
  const did = didFromInception(inception.event)
  const root = await createControllerIdentity({
    seed,
    profile: 0,
    log: { chain: [inception], events: [] },
  })
  const registry = { controllerLogs: logsOf(did, [inception]) }
  {
    const cap = await capOf(root, 'cap-kokuin')
    cases.push(
      revocationCase(
        name('a revocation record whose issuer cannot be resolved fails closed'),
        cap,
        [filed(await revocation(root, 'cap-kokuin'), 'cap-kokuin', did)],
      ),
    )
  }
  {
    const cap = await capOf(root, 'cap-kokuin-forged')
    const forged = resigned(await revocation(root, 'cap-kokuin-forged'), 'AAAA')
    cases.push(
      revocationCase(
        name('a revocation record with a bad signature still does not revoke'),
        cap,
        [filed(forged, 'cap-kokuin-forged', did)],
        registry,
      ),
    )
  }
  {
    const madeUp = 'did:kokuin:zAttackerMadeThisUp'
    const issuer = key(187)
    const cap = await capOf(issuer, 'cap-unrelated')
    const genuine = await revocation(issuer, 'cap-unrelated')
    const [header, body] = genuine.split('.')
    const claims = { ...decodeSignedToken(genuine).payload, iss: madeUp }
    const hostile = `${header}.${b64(claims)}.AAAA`
    if (body == null) throw new Error('fixture')
    const targeted = await capOf(
      createSigningIdentityForDID({ id: madeUp, privateKey: new Uint8Array(32).fill(188) }),
      'cap-unrelated',
    )
    const test = name(
      'a record naming an unrelated unresolvable issuer does not deny the capability',
    )
    cases.push(
      revocationCase(`${test} (unrelated)`, cap, [filed(hostile, 'cap-unrelated', issuer.id)]),
      revocationCase(`${test} (targeted)`, targeted, [filed(hostile, 'cap-unrelated', madeUp)]),
    )
  }
  {
    const cap = await capOf(root, 'cap-kokuin-revoked')
    cases.push(
      revocationCase(
        name('a did:kokuin: revocation record revokes when the registry is supplied'),
        cap,
        [filed(await revocation(root, 'cap-kokuin-revoked'), 'cap-kokuin-revoked', did)],
        registry,
      ),
    )
  }
  {
    const cap = await capOf(root, 'cap-kid-dos')
    const payload = b64({ iss: did, jti: 'cap-kid-dos', rev: true, iat: T })
    const fabricated = `${b64({ typ: 'JWT', alg: 'EdDSA', kid: '#zInventedByTheBackend' })}.${payload}.AAAA`
    const noKid = `${b64({ typ: 'JWT', alg: 'EdDSA' })}.${payload}.AAAA`
    const test = name('a fabricated record with an invented kid does not deny the capability')
    cases.push(
      revocationCase(
        `${test} (invented kid)`,
        cap,
        [filed(fabricated, 'cap-kid-dos', did)],
        registry,
      ),
      revocationCase(`${test} (no kid)`, cap, [filed(noKid, 'cap-kid-dos', did)], registry),
      revocationCase(`${test} (blind)`, cap, [filed(fabricated, 'cap-kid-dos', did)]),
    )
  }
  {
    const issuer = key(189)
    const cap = await jwt(issuer, {
      sub: issuer.id,
      aud: key(190).id,
      act: 'write',
      res: 'doc/1',
      exp: T + HOUR,
      jti: 'grant-shape',
    })
    const nullPayload = 'e30.bnVsbA.x'
    const numericIss = `e30.${b64({ jti: 'grant-shape', iss: 5, rev: true, iat: 0 })}.x`
    const test = name('a record with a malformed payload is not evidence and does not throw')
    cases.push(
      revocationCase(`${test} (a null payload)`, cap, [
        filed(nullPayload, 'grant-shape', issuer.id),
      ]),
      revocationCase(`${test} (a non-string iss)`, cap, [
        filed(numericIss, 'grant-shape', issuer.id),
      ]),
    )
  }
  {
    const prefix = 'a record is bound to the jti it is filed under'
    const issuer = key(191)
    const capA = await capOf(issuer, 'jti-A')
    const capB = await capOf(issuer, 'jti-B')
    const revokesA = await revocation(issuer, 'jti-A')
    const another = name(`${prefix} a genuine revocation of another jti does not revoke`)
    cases.push(
      revocationCase(`${another} (other jti)`, capB, [filed(revokesA, 'jti-B', issuer.id)]),
      revocationCase(`${another} (control)`, capA, [filed(revokesA, 'jti-A', issuer.id)]),
    )
    const capB2 = await capOf(issuer, 'jti-B2')
    const notRevocation = name(`${prefix} a signed token that is not a revocation does not revoke`)
    cases.push(
      revocationCase(`${notRevocation} (the capability itself)`, capB2, [
        filed(capB2, 'jti-B2', issuer.id),
      ]),
      revocationCase(`${notRevocation} (rev: false)`, capB2, [
        filed(await jwt(issuer, { jti: 'jti-B2', rev: false, iat: T }), 'jti-B2', issuer.id),
      ]),
      revocationCase(`${notRevocation} (control)`, capB2, [
        filed(await revocation(issuer, 'jti-B2'), 'jti-B2', issuer.id),
      ]),
    )

    // On the denied-key path, rebuilt on a real log whose second rotate denies the inception key.
    const deniedSeed = new Uint8Array(32).fill(192)
    const icp = await createInception({ seed: deniedSeed, profile: 0 })
    const profileDID = didFromInception(icp.event)
    const rotate = await createRotate({
      seed: deniedSeed,
      profile: 0,
      did: profileDID,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = icp.event.k[0]
    if (leaked == null) throw new Error('fixture')
    const denying = await createRotate({
      seed: deniedSeed,
      profile: 0,
      did: profileDID,
      prior: rotate.event,
      snapshot: { members: [], deny: [keyTarget(leaked)] },
    })
    const denied = { controllerLogs: logsOf(profileDID, [icp, rotate, denying]) }
    const owner = await createControllerIdentity({
      seed: deniedSeed,
      profile: 0,
      log: { chain: [icp, rotate], events: [] },
    })
    const thief = await createControllerIdentity({
      seed: deniedSeed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const ownerB = await capOf(owner, 'jti-B')
    const ownerB2 = await capOf(owner, 'jti-B2')
    const grantDenied = await capOf(owner, 'grant-denied-key')
    const neverPublished = createSigningIdentityForDID({ id: profileDID, privateKey: filled(196) })
    const deniedKey = name('a record signed by a key the issuer has denied still revokes')
    cases.push(
      revocationCase(
        `${deniedKey} (denied key)`,
        grantDenied,
        [filed(await revocation(thief, 'grant-denied-key'), 'grant-denied-key', profileDID)],
        denied,
      ),
      revocationCase(
        `${deniedKey} (never published)`,
        grantDenied,
        [
          filed(
            await revocation(neverPublished, 'grant-denied-key'),
            'grant-denied-key',
            profileDID,
          ),
        ],
        denied,
      ),
    )
    const deniedPath = name(`${prefix} on the denied-key path`)
    cases.push(
      revocationCase(
        `${deniedPath} a revocation of another jti does not revoke`,
        ownerB,
        [filed(await revocation(thief, 'jti-A'), 'jti-B', profileDID)],
        denied,
      ),
      revocationCase(
        `${deniedPath} a revocation of another jti does not revoke (control)`,
        ownerB,
        [filed(await revocation(thief, 'jti-B'), 'jti-B', profileDID)],
        denied,
      ),
      revocationCase(
        `${deniedPath} a token without rev: true does not revoke`,
        ownerB2,
        [filed(await jwt(thief, { jti: 'jti-B2', iat: T }), 'jti-B2', profileDID)],
        denied,
      ),
    )

    const fakeDID = 'did:kokuin:zTestProfile'
    const fake = createSigningIdentityForDID({
      id: fakeDID,
      privateKey: new Uint8Array(32).fill(193),
    })
    const fakeB = await capOf(fake, 'jti-B')
    const unresolvable = name(
      `${prefix} an unresolvable own issuer with a record about another jti is not a fault`,
    )
    cases.push(
      revocationCase(`${unresolvable} (other jti)`, fakeB, [
        filed(await jwt(fake, { jti: 'jti-A', rev: true, iat: T }), 'jti-B', fakeDID),
      ]),
      revocationCase(`${unresolvable} (control)`, fakeB, [
        filed(await jwt(fake, { jti: 'jti-B', rev: true, iat: T }), 'jti-B', fakeDID),
      ]),
    )
  }
  return cases
}

function unitProviderRoutingCases(): Array<Case> {
  // A small-order public key with a signature only ZIP-215 (cofactored) verification accepts: the
  // strict default refuses it as a capability, and ignores it as a revocation record.
  const test =
    'unit: provider-routing: ZIP-215-only capabilities and revocations fail strict default verification'
  const publicKey = new Uint8Array(32)
  publicKey[0] = 1
  const signatureBytes = new Uint8Array(64)
  signatureBytes[0] = 1
  const signature = Buffer.from(signatureBytes).toString('base64url')
  const did = getDID({ codec: CODECS.EdDSA, publicKey })
  const delegate = key(74)
  const header = { typ: 'JWT', alg: 'EdDSA' }
  const payload = { iss: did, sub: did, aud: delegate.id, act: '*', res: '*', jti: 'forged' }
  const raw = `${b64(header)}.${b64(payload)}.${signature}`
  const record = `${b64(header)}.${b64({ iss: did, rev: true, jti: 'forged', iat: 1 })}.${signature}`
  return [
    chainCase(`${test} (checkDelegationChain)`, { ...payload, iss: delegate.id }, [raw]),
    capCase(
      `${test} (checkCapability)`,
      { iss: delegate.id, sub: did, cap: raw },
      {},
      { act: 'read', res: '*' },
    ),
    revocationCase(`${test} (revocation record)`, raw, [filed(record, 'forged', did)]),
  ]
}

// ── Assembly ────────────────────────────────────────────────────────────────────────────────────

async function capabilityCases(): Promise<Array<GoldenCase>> {
  const cases: Array<Case> = [
    ...patternCases(),
    ...(await chainCases()),
    ...(await depthCases()),
    ...(await timeCases()),
    ...(await timeTypeCases()),
    ...(await denyCases()),
    ...(await memberCases()),
    ...(await peer4Cases()),
    ...(await revocationCases()),
    ...(await unitLibCases()),
    ...(await unitAtkChainCases()),
    ...(await unitDenyCases()),
    ...(await unitPeer4Cases()),
    ...(await unitMemberCases()),
    ...(await unitOwnCases()),
    ...(await unitRegistryCases()),
    ...(await unitRevocationCases()),
    ...unitProviderRoutingCases(),
  ]
  const golden: Array<GoldenCase> = []
  for (const { name, input } of cases) {
    // The recorded input is the JSON the Rust runner reads, and the expected value is computed from
    // that same JSON, so nothing JSON drops can make the two disagree.
    const recorded: Fields = json(input)
    golden.push({ name, input: recorded, expected: await run(json(recorded)) })
  }
  return golden
}

const TIMEOUT = 120_000

test(
  'golden: capability checks and revocation',
  async () => {
    checkGolden(file, await capabilityCases())
  },
  TIMEOUT,
)

test.skipIf(process.env.UPDATE_GOLDEN === '1')(
  'golden: verification does not write the vector file',
  async () => {
    const before = { content: readFileSync(file, 'utf8'), mtime: statSync(file).mtimeMs }
    checkGolden(file, await capabilityCases())
    expect(readFileSync(file, 'utf8')).toBe(before.content)
    expect(statSync(file).mtimeMs).toBe(before.mtime)
  },
  TIMEOUT,
)
