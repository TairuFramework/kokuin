import { HozonDB, type Kysely, sql } from '@hozon/db'
import { NodeSQLiteAdapter } from '@hozon/node-sqlite'
import {
  type CapabilityPayload,
  checkCapability,
  createCapability,
  createRevocationRecord,
  TokenRevokedError,
} from '@kokuin/capability'
import {
  createControllerIdentity,
  createControllerResolver,
  createInception,
  createRotate,
  didFromInception,
  keyTarget,
  type SignedEvent,
} from '@kokuin/controller'
import { type CryptoProvider, deriveCompositeKeyPair, nobleCrypto } from '@kokuin/crypto'
import type { CryptoOptions, DIDString } from '@kokuin/token'
import {
  createIdentity as createPeer4Identity,
  createSigningIdentityForDID,
  type MethodRegistry,
  normalizeDID,
  type SigningIdentity,
  stringifyToken,
  verifyToken,
  randomIdentity as writeIdentity,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest'

import {
  createDelegationRevocationBackend,
  createDelegationRevocationChecker,
  type DelegationStoreAPI,
  type DelegationStoreTables,
  delegationStoreDefinition,
  getDelegationStore,
  type InsertRevokedCapability,
  VerifiedRevocationError,
} from '../src/index.js'
import { multiKeyIdentity as createIdentity } from './multi-key-fixture.js'

const HLC = '2026-01-02T00:00:00.000Z:00000000:node-a'

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

function revocation(overrides: Partial<InsertRevokedCapability> = {}): InsertRevokedCapability {
  return {
    jti: 'jti-1',
    revoker_did: 'did:key:revoker',
    revoked_iat: 1_700_000_000,
    revocation_token: 'signed-revocation-1',
    verified_at: null,
    cap_exp: null,
    hlc: HLC,
    ...overrides,
  }
}

async function openStore(): Promise<{ db: HozonDB; store: DelegationStoreAPI }> {
  const db = new HozonDB({ adapter: new NodeSQLiteAdapter({ database: ':memory:' }) })
  db.register(delegationStoreDefinition)
  db.register({
    name: 'raw',
    migrations: {},
    createAPI: (raw: Kysely<DelegationStoreTables>) => raw,
  })
  return { db, store: await getDelegationStore(db) }
}

async function capability(grantor: Pick<SigningIdentity, 'id' | 'signToken'>, jti: string) {
  const iat = nowSeconds()
  return await createCapability({
    signer: grantor,
    payload: {
      sub: grantor.id,
      aud: 'did:key:z6MkAudience',
      act: 'document/write',
      res: '*',
      iat,
      exp: iat + 3600,
      jti,
    },
  })
}

describe('createDelegationRevocationChecker (SQLite)', () => {
  let db: HozonDB
  let store: DelegationStoreAPI

  beforeAll(async () => {
    ;({ db, store } = await openStore())
  })

  afterAll(async () => {
    await db?.close()
  })

  async function storeRevocation(params: {
    revoker: Pick<SigningIdentity, 'id' | 'signToken'>
    jti: string
    verified_at: number | null
  }) {
    const record = await createRevocationRecord({ signer: params.revoker, jti: params.jti })
    await store.addRevocation(
      revocation({
        jti: params.jti,
        revoker_did: params.revoker.id,
        revocation_token: stringifyToken(record),
        verified_at: params.verified_at,
        cap_exp: params.verified_at == null ? null : 1_800_000_000,
      }),
    )
  }

  test('a verified revocation from the capability grantor revokes', async () => {
    const grantor = await createIdentity()
    const jti = 'jti-verified'
    await storeRevocation({ revoker: grantor, jti, verified_at: 1_700_000_100 })

    const check = createDelegationRevocationChecker({ api: store })
    const cap = await capability(grantor, jti)
    const result = check({ token: cap, raw: stringifyToken(cap) })
    await expect(result).rejects.toThrow(`Token revoked: ${jti}`)
    await expect(result).rejects.toMatchObject({
      name: 'VerifiedRevocationError',
      code: 'KK02',
      data: { reason: 'TOKEN_REVOKED', jti },
    })
  })

  test('direct and wrapped revocation errors give the same verdict', async () => {
    const grantor = await createIdentity()
    const jti = 'jti-wrapped'
    await storeRevocation({ revoker: grantor, jti, verified_at: null })
    const token = await capability(grantor, jti)
    const cause = new TokenRevokedError({ jti })

    for (const error of [cause, new Error('Verification failed', { cause })]) {
      const verify = vi.fn(async () => {
        throw error
      })
      const checker = createDelegationRevocationChecker({
        api: store,
        crypto: { ...nobleCrypto, verify },
      })

      await expect(checker.verdict({ token, raw: stringifyToken(token) })).resolves.toBe(true)
      expect(verify).toHaveBeenCalled()
    }
  })

  test('a pending revocation from the capability grantor still revokes', async () => {
    const grantor = await createIdentity()
    const jti = 'jti-pending'
    await storeRevocation({ revoker: grantor, jti, verified_at: null })
    expect((await store.getRevocationByIssuer({ jti, issuer: grantor.id }))?.verified_at).toBeNull()

    const check = createDelegationRevocationChecker({ api: store })
    const cap = await capability(grantor, jti)
    await expect(check({ token: cap, raw: stringifyToken(cap) })).rejects.toThrow(
      `Token revoked: ${jti}`,
    )
  })

  test('a pending revocation from a non-grantor does not revoke', async () => {
    const grantor = await createIdentity()
    const forger = await createIdentity()
    const jti = 'jti-pending-forged'
    await storeRevocation({ revoker: forger, jti, verified_at: null })
    expect(await store.getRevocationByIssuer({ jti, issuer: forger.id })).not.toBeNull()

    const check = createDelegationRevocationChecker({ api: store })
    const cap = await capability(grantor, jti)
    await expect(check({ token: cap, raw: stringifyToken(cap) })).resolves.toBeUndefined()
  })

  test('a revocation binds when the capability presents the grantor’s long form', async () => {
    const grantor = await createPeer4Identity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        { purpose: 'authority', alg: 'ML-DSA-65-Ed25519' },
      ],
      didMethod: 'peer:4',
    })
    const jti = 'jti-peer4-form-skew'
    const record = await grantor.signAuthorityToken({
      payload: { jti, rev: true, iat: nowSeconds() },
      embedLongForm: true,
    })
    await store.addRevocation(
      revocation({
        jti,
        revoker_did: grantor.id,
        revocation_token: stringifyToken(record),
        verified_at: 1_700_000_100,
        cap_exp: 1_800_000_000,
      }),
    )
    const cap = await capability(grantor, jti)
    expect(cap.payload.iss).toBe(grantor.longForm)
    expect(cap.payload.iss).not.toBe(grantor.id)

    const check = createDelegationRevocationChecker({ api: store })
    await expect(
      checkCapability({
        permission: { act: 'document/write', res: '*' },
        payload: { iss: 'did:key:z6MkAudience', sub: grantor.id, cap: [stringifyToken(cap)] },
        verifyToken: check,
      }),
    ).rejects.toThrow(`Token revoked: ${jti}`)
  })

  test('a stored revocation that cannot be read revokes its capability and no other', async () => {
    const grantor = await createIdentity()
    const other = await capability(grantor, 'jti-other')
    const check = createDelegationRevocationChecker({ api: store })
    const raw = await db.getStore<Kysely<DelegationStoreTables>>('raw')

    for (const [jti, verifiedAt] of [
      ['jti-damaged-verified', 1_700_000_100],
      ['jti-damaged-pending', null],
    ] as const) {
      await storeRevocation({ revoker: grantor, jti, verified_at: verifiedAt })
      await raw
        .updateTable('revoked_capabilities')
        .set((eb) => ({ revocation_token: eb.fn('substr', ['revocation_token', sql.lit(9)]) }))
        .where('jti', '=', jti)
        .execute()
      const cap = await capability(grantor, jti)
      const params = { token: cap, raw: stringifyToken(cap) }

      await expect(check.verdict(params)).resolves.toBe(true)
      await expect(check(params)).rejects.toMatchObject({
        name: 'VerifiedRevocationError',
        data: { reason: 'TOKEN_REVOKED', jti },
      })
      await expect(
        createDelegationRevocationBackend(store).get({ jti, issuer: grantor.id }),
      ).rejects.toBeInstanceOf(TokenRevokedError)
      expect(await store.listRevocations(jti)).toHaveLength(1)
    }
    await expect(check.verdict({ token: other, raw: stringifyToken(other) })).resolves.toBe(false)
  })

  test('an unknown jti revokes nothing and writes no row', async () => {
    const grantor = await createIdentity()
    const jti = 'jti-unknown'

    const check = createDelegationRevocationChecker({ api: store })
    const cap = await capability(grantor, jti)
    await expect(check({ token: cap, raw: stringifyToken(cap) })).resolves.toBeUndefined()
    expect(await store.listRevocations(jti)).toEqual([])
  })
})

describe('createDelegationRevocationChecker with a controller issuer', () => {
  let db: HozonDB
  let store: DelegationStoreAPI

  beforeEach(async () => {
    ;({ db, store } = await openStore())
  })

  afterEach(async () => {
    await db.close()
  })

  const registry = (did: string, log: Array<SignedEvent>): MethodRegistry => {
    return [
      createControllerResolver({
        loadLog: async (asked) => (asked === did ? { chain: log, events: [] } : undefined),
      }),
    ]
  }

  async function fileRecord(params: {
    jti: string
    revokerDID: string
    token: string
    hlc?: string
  }) {
    const now = nowSeconds()
    await store.addRevocation({
      jti: params.jti,
      revoker_did: params.revokerDID,
      revoked_iat: now,
      revocation_token: params.token,
      verified_at: now,
      cap_exp: now + 3600,
      hlc: params.hlc ?? HLC,
    })
  }

  test.each(['SQLITE_BUSY: controller log lookup', 'Invalid signature'])(
    'controller lookup fault (%s) while checking a stored revocation rejects',
    async (message) => {
      const seed = new Uint8Array(32).fill(61)
      const icp = await createInception({ seed, profile: 0 })
      const issuer = didFromInception(icp.event)
      const identity = await createControllerIdentity({
        seed,
        profile: 0,
        log: { chain: [icp], events: [] },
      })
      const goodResolver = createControllerResolver({
        loadLog: async () => ({ chain: [icp], events: [] }),
      })
      const jti = 'revocation-controller-fault'
      const now = nowSeconds()
      const cap = await createCapability({
        signer: identity,
        payload: {
          sub: issuer,
          aud: 'did:key:z6MkAudience',
          act: 'document/write',
          res: '*',
          jti,
          iat: now,
          exp: now + 3600,
        },
      })
      const capRaw = stringifyToken(cap)
      const verified = await verifyToken<CapabilityPayload>({
        keyPurpose: 'authority',
        token: capRaw,
        methods: [goodResolver],
        historic: true,
      })
      const record = await createRevocationRecord({ signer: identity, jti })
      await fileRecord({ jti, revokerDID: issuer, token: stringifyToken(record) })
      const failure = new Error(message)
      const faultResolver = {
        ...goodResolver,
        resolve: async () => {
          throw failure
        },
        resolveHistoric: async () => {
          throw failure
        },
      }

      await expect(
        createDelegationRevocationChecker({ api: store, methods: [faultResolver] })({
          token: verified,
          raw: capRaw,
        }),
      ).rejects.toBe(failure)
    },
  )

  test('an own-issuer resolver fault rejects even when the checker returns normally', async () => {
    const seed = new Uint8Array(32).fill(63)
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const issuer = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const jti = 'jti-fault-own-issuer'
    const fragmented = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(writeIdentity().privateKey),
      id: `${did}#key-1` as DIDString,
      privateKey: writeIdentity().privateKey,
    })
    const record = await fragmented.signToken({ payload: { jti, rev: true, iat: nowSeconds() } })
    await fileRecord({ jti, revokerDID: did, token: stringifyToken(record) })
    const failure = new Error('SQLITE_BUSY: controller log lookup')
    const faultResolver = {
      ...createControllerResolver({ loadLog: async () => ({ chain: [icp], events: [] }) }),
      resolveHistoric: async () => {
        throw failure
      },
    }
    const cap = await capability(issuer, jti)

    await expect(
      createDelegationRevocationChecker({ api: store, methods: [faultResolver] }).verdict({
        token: cap,
        raw: stringifyToken(cap),
      }),
    ).rejects.toBe(failure)
  })

  test('an unresolvable foreign issuer in the row revokes nothing', async () => {
    const seed = new Uint8Array(32).fill(64)
    const icp = await createInception({ seed, profile: 0 })
    const foreign = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const grantor = await createIdentity()
    const jti = 'jti-foreign-unresolvable'
    const record = await createRevocationRecord({ signer: foreign, jti })
    await fileRecord({ jti, revokerDID: grantor.id, token: stringifyToken(record) })
    const resolver = createControllerResolver({ loadLog: async () => undefined })
    const cap = await capability(grantor, jti)

    await expect(
      createDelegationRevocationChecker({ api: store, methods: [resolver] }).verdict({
        token: cap,
        raw: stringifyToken(cap),
      }),
    ).resolves.toBe(false)
  })

  test('a store fault rejects with the fault', async () => {
    const issuer = await createIdentity()
    const failure = new Error('SQLITE_BUSY: revocation lookup')
    const faulty: DelegationStoreAPI = {
      ...store,
      getRevocationByIssuer: async () => {
        throw failure
      },
    }
    const cap = await capability(issuer, 'jti-store-fault')

    await expect(
      createDelegationRevocationChecker({ api: faulty }).verdict({
        token: cap,
        raw: stringifyToken(cap),
      }),
    ).rejects.toBe(failure)
  })

  test('rotated issuer: a revocation signed before a rotate still revokes', async () => {
    const seed = new Uint8Array(32).fill(71)
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const beforeRotate = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const jti = 'jti-rotated'
    const record = await createRevocationRecord({ signer: beforeRotate, jti })
    await fileRecord({ jti, revokerDID: did, token: stringifyToken(record) })
    const cap = await capability(beforeRotate, jti)

    const check = createDelegationRevocationChecker({
      api: store,
      methods: registry(did, [icp, rotate]),
    })
    await expect(check({ token: cap, raw: stringifyToken(cap) })).rejects.toBeInstanceOf(
      VerifiedRevocationError,
    )
  })

  test('denied key: a revocation signed by a since-denied key still revokes', async () => {
    const seed = new Uint8Array(32).fill(53)
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const rotate = await createRotate({
      seed,
      profile: 0,
      did,
      prior: icp.event,
      snapshot: { members: [], deny: [] },
    })
    const leaked = icp.event.k[0]
    if (leaked === undefined) throw new Error('expected inception key')
    const revoked: Array<SignedEvent> = [
      icp,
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
      log: { chain: [icp], events: [] },
    })
    const owner = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: revoked, events: [] },
    })
    const jti = 'jti-denied-key'
    const record = await createRevocationRecord({ signer: thief, jti })
    await fileRecord({ jti, revokerDID: did, token: stringifyToken(record) })
    const cap = await capability(owner, jti)

    const check = createDelegationRevocationChecker({
      api: store,
      methods: registry(did, revoked),
    })
    await expect(check({ token: cap, raw: stringifyToken(cap) })).rejects.toBeInstanceOf(
      VerifiedRevocationError,
    )
  })

  test('a record naming a key the issuer never published revokes nothing', async () => {
    const seed = new Uint8Array(32).fill(81)
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const issuer = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const unpublished = (await createInception({ seed: new Uint8Array(32).fill(82), profile: 0 }))
      .event.k[0]
    if (unpublished === undefined) throw new Error('expected inception key')
    const forger = createSigningIdentityForDID({
      alg: 'EdDSA',
      publicKey: ed25519.getPublicKey(writeIdentity().privateKey),
      id: did,
      privateKey: writeIdentity().privateKey,
    })
    const jti = 'jti-unpublished-kid'
    const record = await forger.signToken({
      payload: { jti, rev: true, iat: nowSeconds() },
      header: { kid: keyTarget(unpublished) },
    })
    await fileRecord({ jti, revokerDID: did, token: stringifyToken(record) })
    const cap = await capability(issuer, jti)

    const check = createDelegationRevocationChecker({
      api: store,
      methods: registry(did, [icp]),
    })
    await expect(check.verdict({ token: cap, raw: stringifyToken(cap) })).resolves.toBe(false)
  })

  test('never-published key: a record from an unrelated identity revokes nothing', async () => {
    const seed = new Uint8Array(32).fill(91)
    const icp = await createInception({ seed, profile: 0 })
    const did = didFromInception(icp.event)
    const issuer = await createControllerIdentity({
      seed,
      profile: 0,
      log: { chain: [icp], events: [] },
    })
    const jti = 'jti-never-published'
    const record = await createRevocationRecord({ signer: await createIdentity(), jti })
    await fileRecord({ jti, revokerDID: did, token: stringifyToken(record) })
    const cap = await capability(issuer, jti)

    const check = createDelegationRevocationChecker({
      api: store,
      methods: registry(did, [icp]),
    })
    await expect(check.verdict({ token: cap, raw: stringifyToken(cap) })).resolves.toBe(false)
  })

  test('a stored record with a null payload revokes', async () => {
    const issuer = await createIdentity()
    const jti = 'jti-null-payload'
    const b64u = (json: string) => Buffer.from(json).toString('base64url')
    await fileRecord({ jti, revokerDID: issuer.id, token: `${b64u('{}')}.${b64u('null')}.x` })
    const cap = await capability(issuer, jti)

    const verdict = createDelegationRevocationChecker({ api: store }).verdict({
      token: cap,
      raw: stringifyToken(cap),
    })
    await expect(verdict).resolves.toBe(true)
  })

  test('a record signed by another issuer does not revoke the row’s issuer', async () => {
    const x = await createIdentity()
    const y = await createIdentity()
    const jti = 'jti-cross-issuer'
    const record = await createRevocationRecord({ signer: y, jti })
    await fileRecord({ jti, revokerDID: x.id, token: stringifyToken(record) })
    expect((await store.getRevocationByIssuer({ jti, issuer: x.id }))?.revocation_token).toBe(
      stringifyToken(record),
    )
    const cap = await capability(x, jti)

    const verdict = createDelegationRevocationChecker({ api: store }).verdict({
      token: cap,
      raw: stringifyToken(cap),
    })
    await expect(verdict).resolves.toBe(false)
  })

  test('the backend scopes records by issuer', async () => {
    const a = await createPeer4Identity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        { purpose: 'authority', alg: 'ML-DSA-65-Ed25519' },
      ],
      didMethod: 'peer:4',
    })
    const b = await createIdentity()
    const jti = 'jti-scoped'
    const recordA = await createRevocationRecord({ signer: a, jti })
    const recordB = await createRevocationRecord({ signer: b, jti })
    await fileRecord({ jti, revokerDID: a.id, token: stringifyToken(recordA) })
    await fileRecord({ jti, revokerDID: b.id, token: stringifyToken(recordB) })

    const backend = createDelegationRevocationBackend(store)
    const found = await backend.get({ jti, issuer: normalizeDID(a.longForm) })
    expect(found && stringifyToken(found)).toBe(stringifyToken(recordA))
    expect(await backend.get({ jti, issuer: 'did:key:unknown' })).toBeUndefined()
  })

  test('a genuine revocation of another jti filed under this one does not revoke', async () => {
    const x = await createIdentity()
    const revokesA = await createRevocationRecord({ signer: x, jti: 'jti-A' })
    await fileRecord({ jti: 'jti-B', revokerDID: x.id, token: stringifyToken(revokesA) })
    const capB = await capability(x, 'jti-B')

    const check = createDelegationRevocationChecker({ api: store })
    await expect(check.verdict({ token: capB, raw: stringifyToken(capB) })).resolves.toBe(false)
  })

  test('a capability token filed as a revocation does not revoke', async () => {
    const x = await createIdentity()
    const capB2 = await capability(x, 'jti-B2')
    await fileRecord({ jti: 'jti-B2', revokerDID: x.id, token: stringifyToken(capB2) })

    const check = createDelegationRevocationChecker({ api: store })
    await expect(check.verdict({ token: capB2, raw: stringifyToken(capB2) })).resolves.toBe(false)
    await fileRecord({
      jti: 'jti-B2',
      revokerDID: x.id,
      token: stringifyToken(await createRevocationRecord({ signer: x, jti: 'jti-B2' })),
      hlc: '2026-01-03T00:00:00.000Z:00000000:node-a',
    })
    await expect(check.verdict({ token: capB2, raw: stringifyToken(capB2) })).resolves.toBe(true)
  })

  test('the backend drops a record whose jti differs from the one asked for', async () => {
    const x = await createIdentity()
    const revokesA = await createRevocationRecord({ signer: x, jti: 'jti-A' })
    await fileRecord({ jti: 'jti-B', revokerDID: x.id, token: stringifyToken(revokesA) })
    await fileRecord({ jti: 'jti-A', revokerDID: x.id, token: stringifyToken(revokesA) })

    const backend = createDelegationRevocationBackend(store)
    expect(await backend.get({ jti: 'jti-B', issuer: normalizeDID(x.id) })).toBeUndefined()
    expect(await backend.get({ jti: 'jti-A', issuer: normalizeDID(x.id) })).toBeDefined()
  })
})

test('tracked revocation dependencies retain crypto verification and sentinel errors', async () => {
  const { db, store } = await openStore()
  try {
    const keys = deriveCompositeKeyPair({ seed: new Uint8Array(32).fill(25) })
    const signer = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: keys.publicKey,
      id: 'did:test:tracked-provider',
      privateKey: keys.privateKey,
    })
    const issuer = { ...signer, signAuthorityToken: signer.signToken }
    const token = await capability(issuer, 'provider-revocation')
    const record = await createRevocationRecord({ signer: issuer, jti: 'provider-revocation' })
    await store.addRevocation(
      revocation({
        jti: 'provider-revocation',
        revoker_did: issuer.id,
        revocation_token: stringifyToken(record),
      }),
    )
    const sentinel = new Error('revocation provider failed')
    let calls = 0
    let resolutions = 0
    const crypto: CryptoProvider = {
      sign: async () => {
        throw new Error('Unexpected sign')
      },
      signBatch: async () => {
        throw new Error('Unexpected sign batch')
      },
      verify: async () => {
        calls++
        throw sentinel
      },
      verifyBatch: async () => {
        throw new Error('Unexpected verify batch')
      },
      blake3: async () => {
        throw new Error('Unexpected hash')
      },
      blake3Batch: async () => {
        throw new Error('Unexpected hash batch')
      },
    }
    const options: CryptoOptions & { methods: MethodRegistry } = {
      crypto,
      methods: [
        {
          method: 'test',
          resolveHistoric: async () => {
            resolutions++
            return { alg: issuer.alg, publicKey: issuer.publicKey }
          },
          resolve: async () => {
            resolutions++
            return { alg: issuer.alg, publicKey: issuer.publicKey }
          },
        },
      ],
    }
    const checker = createDelegationRevocationChecker({ api: store, ...options })
    options.crypto = {
      ...crypto,
      verify: async () => {
        throw new Error('Replacement provider')
      },
    }
    await expect(checker({ token, raw: stringifyToken(token) })).rejects.toBe(sentinel)
    expect(calls).toBe(1)
    expect(resolutions).toBeGreaterThan(0)
  } finally {
    await db.close()
  }
})
