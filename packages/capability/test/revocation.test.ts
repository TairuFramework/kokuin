import { compositePublicKey, deriveCompositeKeyPair } from '@kokuin/crypto'
import type {
  DIDMethodResolverResolveHistoricParams,
  DIDMethodResolverResolveParams,
  MultiKeyIdentity,
} from '@kokuin/token'
import {
  createIdentity,
  createInMemoryDIDCache,
  createPeer4DocumentMethod,
  createSigningIdentityForDID,
  type DIDDoc,
  type DIDMethodResolver,
  type DIDString,
  decodePeer4,
  decodeSignedToken,
  IssuerKeyNotFoundError,
  isDIDDocumentMissingError,
  type KeySigningIdentity,
  normalizeDID,
  randomPrivateKey,
  type SigningIdentity,
  stringifyToken,
  UnresolvableIssuerError,
} from '@kokuin/token'
import { b64uFromJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import { type CapabilityPayload, checkDelegationChain, createCapability } from '../src/index.js'
import {
  createMemoryRevocationBackend,
  createRevocationChecker,
  createRevocationRecord,
  type RevocationRecord,
} from '../src/revocation.js'
import { authorityIdentity as randomIdentity } from './authority-fixture.js'
import { splitToken } from './token-object.js'

const profileDID = 'did:kokuin:zTestProfile' as DIDString

function buildProfile(): { identity: SigningIdentity; resolver: DIDMethodResolver } {
  const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
  const identity = createSigningIdentityForDID({
    alg: 'ML-DSA-65-Ed25519',
    publicKey: compositePublicKey(signingPrivateKey),
    id: profileDID,
    privateKey: signingPrivateKey,
  })
  const resolver: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async ({ did }: DIDMethodResolverResolveParams) => {
      if (did !== profileDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      return { alg: 'ML-DSA-65-Ed25519', publicKey: identity.publicKey }
    },
    resolveHistoric: async ({ did }: DIDMethodResolverResolveHistoricParams) => {
      if (did !== profileDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      return { alg: 'ML-DSA-65-Ed25519', publicKey: identity.publicKey }
    },
  }
  return { identity, resolver }
}

describe('revocation', () => {
  test.each([1_700_000_000, 0])('signs a revocation atTime %s', async (atTime) => {
    const signer = randomIdentity()
    const record = await createRevocationRecord({ signer, jti: 'explicit-time', atTime })
    expect(record.payload.iat).toBe(atTime)
  })

  test('createMemoryRevocationBackend stores signed records by issuer and jti', async () => {
    const signer = randomIdentity()
    const other = randomIdentity()
    const backend = createMemoryRevocationBackend()
    expect(await backend.get({ jti: 'some-jti', issuer: normalizeDID(signer.id) })).toBeUndefined()
    const record = await createRevocationRecord({ signer, jti: 'some-jti' })
    await backend.add(record)
    expect(await backend.get({ jti: 'some-jti', issuer: normalizeDID(signer.id) })).toBeDefined()
    expect(await backend.get({ jti: 'some-jti', issuer: normalizeDID(other.id) })).toBeUndefined()
  })

  test('add rejects a record with a forged signature', async () => {
    const signer = randomIdentity()
    const backend = createMemoryRevocationBackend()
    const record = await createRevocationRecord({ signer, jti: 'cap-1' })
    const forged = { ...record, signature: 'AAAA' }
    await expect(backend.add(forged)).rejects.toThrow()
    expect(await backend.get({ jti: 'cap-1', issuer: normalizeDID(signer.id) })).toBeUndefined()
  })

  test('createRevocationChecker returns a VerifyTokenHook', () => {
    const backend = createMemoryRevocationBackend()
    const checker = createRevocationChecker({ backend })
    expect(typeof checker).toBe('function')
  })

  test('checker passes for non-revoked token', async () => {
    const backend = createMemoryRevocationBackend()
    const checker = createRevocationChecker({ backend })

    const signer = randomIdentity()
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-1',
      },
    })

    await checker({ token: capability, raw: stringifyToken(capability) })
  })

  test('checker rejects a token revoked by its own issuer', async () => {
    const backend = createMemoryRevocationBackend()
    const checker = createRevocationChecker({ backend })

    const signer = randomIdentity()
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-revoked',
      },
    })

    await backend.add(await createRevocationRecord({ signer, jti: 'cap-revoked' }))

    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )
  })

  test('a record signed by a key the issuer has denied still revokes', async () => {
    const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
    const identity = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: compositePublicKey(signingPrivateKey),
      id: profileDID,
      privateKey: signingPrivateKey,
    })
    const liveKid = '#zLiveAuthorityKey'
    const deniedKid = '#zLeakedAuthorityKey'
    const keyFor = async ({ did, header }: DIDMethodResolverResolveParams) => {
      if (did !== profileDID) {
        throw new Error(`Unknown DID: ${did}`)
      }
      if (header?.kid != null && header.kid !== liveKid) {
        throw new IssuerKeyNotFoundError({
          message: `kid names a key the controller does not hold: ${header.kid}`,
        })
      }
      return { alg: 'ML-DSA-65-Ed25519' as const, publicKey: identity.publicKey }
    }
    const resolver: DIDMethodResolver = {
      method: 'kokuin',
      resolve: keyFor,
      resolveHistoric: keyFor,
      resolveDenySet: async () => new Set([deniedKid]),
    }
    const options = { methods: [resolver] }

    const capability = await createCapability({
      signer: identity,
      payload: { sub: profileDID, aud: 'did:key:bob', act: '*', res: '*', jti: 'grant-denied-key' },
      header: undefined,
      ...options,
    })

    const bySignedKey = async (kid: string): Promise<RevocationRecord> => {
      return (await identity.signToken({
        payload: { jti: 'grant-denied-key', rev: true, iat: Math.floor(Date.now() / 1000) },
        header: { kid },
      })) as RevocationRecord
    }

    const stored = await bySignedKey(deniedKid)
    const denied = createRevocationChecker({
      backend: { add: async () => {}, get: async () => stored },
      ...options,
    })
    await expect(denied({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )

    const planted = await bySignedKey('#zNeverPublished')
    const forged = createRevocationChecker({
      backend: { add: async () => {}, get: async () => planted },
      ...options,
    })
    await expect(
      forged({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()
  })

  test('a revocation signed by a different issuer does not revoke the token', async () => {
    const backend = createMemoryRevocationBackend()
    const checker = createRevocationChecker({ backend })

    const issuer = randomIdentity()
    const attacker = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-target',
      },
    })

    await backend.add(await createRevocationRecord({ signer: attacker, jti: 'cap-target' }))

    await checker({ token: capability, raw: stringifyToken(capability) })
  })

  test('a foreign-issuer record for the same jti does not displace the real revocation', async () => {
    const issuer = randomIdentity()
    const holder = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: holder.id,
        act: '*',
        res: '*',
        jti: 'cap-squatted',
      },
    })
    const genuine = await createRevocationRecord({ signer: issuer, jti: 'cap-squatted' })
    const foreign = await createRevocationRecord({ signer: holder, jti: 'cap-squatted' })

    const after = createMemoryRevocationBackend()
    await after.add(genuine)
    await after.add(foreign)
    await expect(
      createRevocationChecker({ backend: after })({
        token: capability,
        raw: stringifyToken(capability),
      }),
    ).rejects.toThrow('revoked')

    const before = createMemoryRevocationBackend()
    await before.add(foreign)
    await before.add(genuine)
    await expect(
      createRevocationChecker({ backend: before })({
        token: capability,
        raw: stringifyToken(capability),
      }),
    ).rejects.toThrow('revoked')
  })

  test('checker asks the backend for the token issuer, normalized', async () => {
    const issuer = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-asked',
      },
    })
    const calls: Array<[string, string]> = []
    const checker = createRevocationChecker({
      backend: {
        add: async () => {},
        get: async ({ jti, issuer: iss }) => {
          calls.push([jti, iss])
          return undefined
        },
      },
    })
    await checker({ token: capability, raw: stringifyToken(capability) })
    expect(calls).toEqual([['cap-asked', normalizeDID(issuer.id)]])
  })

  test('checker re-verifies and ignores a forged record from an untrusting backend', async () => {
    const issuer = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-forged',
      },
    })

    const genuine = await createRevocationRecord({ signer: issuer, jti: 'cap-forged' })
    const forged = { ...genuine, signature: 'AAAA' }
    const untrustingBackend = {
      async add() {},
      async get() {
        return forged
      },
    }
    const checker = createRevocationChecker({ backend: untrustingBackend })

    await checker({ token: capability, raw: stringifyToken(capability) })
  })

  test('checker integrates with checkDelegationChain', async () => {
    const backend = createMemoryRevocationBackend()
    const checker = createRevocationChecker({ backend })

    const root = randomIdentity()
    const peer = randomIdentity()

    const delegation = await createCapability({
      signer: root,
      payload: {
        sub: root.id,
        aud: peer.id,
        act: '*',
        res: '*',
        jti: 'delegation-1',
      },
    })

    const subDelegation = await createCapability({
      signer: peer,
      payload: {
        sub: root.id,
        aud: 'did:key:service',
        act: 'read',
        res: 'data/*',
        jti: 'sub-delegation-1',
      },
      header: undefined,
      parentCapability: stringifyToken(delegation),
    })

    await checkDelegationChain({
      payload: subDelegation.payload,
      capabilities: [stringifyToken(delegation)],
      verifyToken: checker,
    })

    await backend.add(await createRevocationRecord({ signer: root, jti: 'delegation-1' }))

    await expect(
      checkDelegationChain({
        payload: subDelegation.payload,
        capabilities: [stringifyToken(delegation)],
        verifyToken: checker,
      }),
    ).rejects.toThrow('revoked')
  })

  test('createRevocationRecord produces a signed revocation', async () => {
    const signer = randomIdentity()
    const record = await createRevocationRecord({ signer, jti: 'cap-to-revoke' })
    expect(record.payload.jti).toBe('cap-to-revoke')
    expect(record.payload.iss).toBe(signer.id)
    expect(record.payload.rev).toBe(true)
    expect(typeof record.payload.iat).toBe('number')
    expect(typeof record.signature).toBe('string')
  })

  test('a did:peer:4 signer produces a revocation record a cold verifier can check', async () => {
    const signer = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
    })
    const record = await createRevocationRecord({ signer, jti: 'cap-peer4' })
    expect(record.payload.iss).toBe(signer.longForm)

    const backend = createMemoryRevocationBackend()
    await backend.add(record)

    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-peer4',
      },
    })
    const checker = createRevocationChecker({ backend })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )

    const shortFormRecord = (await signer.signAuthorityToken({
      payload: { jti: 'cap-peer4-short', rev: true, iat: Math.floor(Date.now() / 1000) },
      embedLongForm: false,
    })) as RevocationRecord
    await expect(backend.add(shortFormRecord)).rejects.toThrow(/Unknown DID/)
  })

  async function buildShortFormRecord(jti: string): Promise<{
    signer: MultiKeyIdentity
    record: RevocationRecord
    doc: DIDDoc
  }> {
    const signer = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
    })
    const record = (await signer.signAuthorityToken({
      payload: { jti, rev: true, iat: Math.floor(Date.now() / 1000) },
      embedLongForm: false,
    })) as RevocationRecord
    expect(record.payload.iss).toBe(signer.id)
    return { signer, record, doc: decodePeer4({ longForm: signer.longForm }).doc }
  }

  test('a short-form did:peer:4 record revokes when the checker is given a resolver', async () => {
    const { signer, record, doc } = await buildShortFormRecord('cap-shortform')
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-shortform',
      },
    })
    const resolver = (did: string) => (did === signer.id ? doc : undefined)

    const backend = createMemoryRevocationBackend({ resolver })
    await backend.add(record)
    const checker = createRevocationChecker({ backend, resolver })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )

    const blind = createRevocationChecker({ backend })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )
    await expect(blind({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a short-form did:peer:4 record revokes when resolution comes only from the cache', async () => {
    const { signer, record, doc } = await buildShortFormRecord('cap-cached')
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-cached',
      },
    })
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm: signer.id, doc })

    const backend = createMemoryRevocationBackend({ cache })
    await backend.add(record)
    const checker = createRevocationChecker({ backend, cache })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )

    const blind = createRevocationChecker({
      backend,
      cache: createInMemoryDIDCache(),
    })
    await expect(blind({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test.each(['resolver', 'method'] as const)(
    'a missing peer4 document escapes the revocation check through a %s',
    async (source) => {
      const { signer, record, doc } = await buildShortFormRecord('cap-missing-document')
      const capability = await createCapability({
        signer,
        payload: {
          sub: signer.id,
          aud: 'did:key:bob',
          act: '*',
          res: '*',
          jti: 'cap-missing-document',
        },
      })
      const backend = createMemoryRevocationBackend({ resolver: () => doc })
      await backend.add(record)
      const checker = createRevocationChecker({
        backend,
        ...(source === 'resolver'
          ? { resolver: async () => undefined }
          : { methods: [createPeer4DocumentMethod({ load: async () => undefined })] }),
      })
      await expect(
        checker({ token: capability, raw: stringifyToken(capability) }),
      ).rejects.toSatisfy(
        (error: unknown) => isDIDDocumentMissingError(error) && error.shortForm === signer.id,
      )
    },
  )

  test('a resolver that throws denies rather than silently passing', async () => {
    const { signer, record, doc } = await buildShortFormRecord('cap-throwing')
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-throwing',
      },
    })
    const backend = createMemoryRevocationBackend({ resolver: () => doc })
    await backend.add(record)

    const down = createRevocationChecker({
      backend,
      resolver: () => {
        throw new Error('ECONNREFUSED')
      },
    })
    await expect(down({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )

    const brokenCache = createRevocationChecker({
      backend,
      cache: {
        get: async () => {
          throw new Error('cache backend unavailable')
        },
        set: async () => {},
      },
    })
    await expect(
      brokenCache({ token: capability, raw: stringifyToken(capability) }),
    ).rejects.toThrow(UnresolvableIssuerError)

    const up = createRevocationChecker({ backend, resolver: () => doc })
    await expect(up({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )
  })

  test('a resolver answering with a mismatched doc denies rather than silently passing', async () => {
    const { signer, record, doc } = await buildShortFormRecord('cap-mismatch')
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-mismatch',
      },
    })
    const backend = createMemoryRevocationBackend({ resolver: () => doc })
    await backend.add(record)

    const other = await createIdentity({
      keys: [
        { purpose: 'write', alg: 'EdDSA' },
        { purpose: 'kem', alg: 'X-Wing' },
        {
          purpose: 'authority',
          alg: 'ML-DSA-65-Ed25519',
          privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
        },
      ],
    })
    const lying = createRevocationChecker({
      backend,
      resolver: () => decodePeer4({ longForm: other.longForm }).doc,
    })
    await expect(lying({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a resolver answering with an oversized doc denies rather than silently passing', async () => {
    const { signer, record, doc } = await buildShortFormRecord('cap-oversized')
    const capability = await createCapability({
      signer,
      payload: {
        sub: signer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-oversized',
      },
    })
    const backend = createMemoryRevocationBackend({ resolver: () => doc })
    await backend.add(record)

    const template = doc.verificationMethod[0]
    if (template === undefined) throw new Error('fixture')
    const oversized = {
      ...doc,
      verificationMethod: Array.from({ length: 500 }, (_, index) => {
        return {
          ...template,
          id: `#key-${index}`,
        }
      }),
    }
    const flooding = createRevocationChecker({ backend, resolver: () => oversized })
    await expect(flooding({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a revocation record whose issuer cannot be resolved fails closed', async () => {
    const { identity: root, resolver } = buildProfile()
    const capability = await createCapability({
      signer: root,
      payload: {
        sub: root.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-kokuin',
      },
    })

    const backend = createMemoryRevocationBackend({ methods: [resolver] })
    await backend.add(await createRevocationRecord({ signer: root, jti: 'cap-kokuin' }))

    const checker = createRevocationChecker({ backend })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a revocation record with a bad signature still does not revoke', async () => {
    const { identity: root, resolver } = buildProfile()
    const capability = await createCapability({
      signer: root,
      payload: {
        sub: root.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-kokuin-forged',
      },
    })

    const genuine = await createRevocationRecord({ signer: root, jti: 'cap-kokuin-forged' })
    const forged = { ...genuine, signature: 'AAAA' }
    const untrustingBackend = {
      async add() {},
      async get() {
        return forged
      },
    }

    const checker = createRevocationChecker({
      backend: untrustingBackend,
      methods: [resolver],
    })
    await expect(
      checker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()
  })

  test('a record naming an unrelated unresolvable issuer does not deny the capability', async () => {
    const madeUpDID = 'did:kokuin:zAttackerMadeThisUp' as DIDString
    const issuer = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-unrelated',
      },
    })

    const genuine = await createRevocationRecord({ signer: issuer, jti: 'cap-unrelated' })
    const payload = { ...genuine.payload, iss: madeUpDID }
    const hostile: RevocationRecord = {
      ...genuine,
      payload,
      signature: 'AAAA',
      data: `${b64uFromJSON(genuine.header)}.${b64uFromJSON(payload)}`,
    }
    const hostileBackend = {
      async add() {},
      async get() {
        return hostile
      },
    }
    const checker = createRevocationChecker({ backend: hostileBackend })

    await expect(
      checker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()

    const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
    const madeUpIdentity = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: compositePublicKey(signingPrivateKey),
      id: madeUpDID,
      privateKey: signingPrivateKey,
    })
    const targeted = await createCapability({
      signer: madeUpIdentity,
      payload: {
        sub: madeUpDID,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-unrelated',
      },
    })
    await expect(checker({ token: targeted, raw: stringifyToken(targeted) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a did:kokuin: revocation record revokes when the registry is supplied', async () => {
    const { identity: root, resolver } = buildProfile()
    const capability = await createCapability({
      signer: root,
      payload: {
        sub: root.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-kokuin-revoked',
      },
    })

    const backend = createMemoryRevocationBackend({ methods: [resolver] })
    await backend.add(await createRevocationRecord({ signer: root, jti: 'cap-kokuin-revoked' }))

    const checker = createRevocationChecker({ backend, methods: [resolver] })
    await expect(checker({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      'revoked',
    )
  })

  const currentKid = '#zCurrentKey'

  function buildKidProfile(identity: KeySigningIdentity): DIDMethodResolver {
    return {
      method: 'kokuin',
      resolve: async ({ did, header }) => {
        if (did !== profileDID) {
          throw new Error(`Unknown DID: ${did}`)
        }
        if (header.kid != null && header.kid !== currentKid) {
          throw new IssuerKeyNotFoundError({
            message: `Controller ${did} kid names a key outside the current generation: `,
          })
        }
        return { alg: 'ML-DSA-65-Ed25519' as const, publicKey: identity.publicKey }
      },
      resolveHistoric: async ({ did, header }) => {
        if (did !== profileDID) {
          throw new Error(`Unknown DID: ${did}`)
        }
        if (header.kid != null && header.kid !== currentKid) {
          throw new IssuerKeyNotFoundError({
            message: `Controller ${did} kid names a key outside the current generation: `,
          })
        }
        return { alg: 'ML-DSA-65-Ed25519' as const, publicKey: identity.publicKey }
      },
    }
  }

  test('a fabricated record with an invented kid does not deny the capability', async () => {
    const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
    const root = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: compositePublicKey(signingPrivateKey),
      id: profileDID,
      privateKey: signingPrivateKey,
    })
    const resolver = buildKidProfile(root)
    const capability = await createCapability({
      signer: root,
      payload: {
        sub: root.id,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-kid-dos',
      },
    })

    const fabricated = {
      header: { typ: 'JWT', alg: 'ML-DSA-65-Ed25519', kid: '#zInventedByTheBackend' },
      payload: {
        iss: profileDID,
        jti: 'cap-kid-dos',
        rev: true,
        iat: Math.floor(Date.now() / 1000),
      },
      signature: 'AAAA',
    } as unknown as RevocationRecord
    const hostile = (record: RevocationRecord) => {
      return {
        async add() {},
        async get() {
          return record
        },
      }
    }

    const checker = createRevocationChecker({
      backend: hostile(fabricated),
      methods: [resolver],
    })
    await expect(
      checker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()

    const noKid = {
      ...fabricated,
      header: { typ: 'JWT', alg: 'ML-DSA-65-Ed25519' },
    } as RevocationRecord
    const noKidChecker = createRevocationChecker({
      backend: hostile(noKid),
      methods: [resolver],
    })
    await expect(
      noKidChecker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()

    const blind = createRevocationChecker({ backend: hostile(fabricated) })
    await expect(blind({ token: capability, raw: stringifyToken(capability) })).rejects.toThrow(
      UnresolvableIssuerError,
    )
  })

  test('a genuine record under a retired key does not deny a capability reusing its jti', async () => {
    const retiredPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
    const retired = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: compositePublicKey(retiredPrivateKey),
      id: profileDID,
      privateKey: retiredPrivateKey,
    })
    const currentPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
    const current = createSigningIdentityForDID({
      alg: 'ML-DSA-65-Ed25519',
      publicKey: compositePublicKey(currentPrivateKey),
      id: profileDID,
      privateKey: currentPrivateKey,
    })
    const resolver = buildKidProfile(current)
    const iat = Math.floor(Date.now() / 1000)

    const capability = await createCapability({
      signer: current,
      payload: {
        sub: profileDID,
        aud: 'did:key:bob',
        act: '*',
        res: '*',
        jti: 'cap-reused-jti',
      },
    })
    const stale = (await retired.signToken({
      payload: { jti: 'cap-reused-jti', rev: true, iat },
      header: { kid: '#zRetiredKey' },
    })) as RevocationRecord

    const checker = createRevocationChecker({
      backend: {
        async add() {},
        async get() {
          return stale
        },
      },
      methods: [resolver],
    })
    await expect(
      checker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()

    const live = (await current.signToken({
      payload: { jti: 'cap-reused-jti', rev: true, iat },
      header: { kid: currentKid },
    })) as RevocationRecord
    const liveChecker = createRevocationChecker({
      backend: {
        async add() {},
        async get() {
          return live
        },
      },
      methods: [resolver],
    })
    await expect(
      liveChecker({ token: capability, raw: stringifyToken(capability) }),
    ).rejects.toThrow('revoked')
  })

  test.each([
    ['a null payload', null],
    ['a non-string iss', { jti: 'grant-shape', iss: 5, rev: true, iat: 0 }],
  ])('a record with %s is not evidence and does not throw', async (_label, payload) => {
    const issuer = randomIdentity()
    const capability = await createCapability({
      signer: issuer,
      payload: {
        sub: issuer.id,
        aud: randomIdentity().id,
        act: 'write',
        res: 'doc/1',
        exp: Math.floor(Date.now() / 1000) + 3600,
        jti: 'grant-shape',
      },
    })
    const record = {
      data: 'e30.bnVsbA',
      header: {},
      payload,
      signature: 'x',
    } as unknown as RevocationRecord
    const checker = createRevocationChecker({
      backend: { add: async () => {}, get: async () => record },
    })
    await expect(
      checker({ token: capability, raw: stringifyToken(capability) }),
    ).resolves.toBeUndefined()
  })

  describe('a record is bound to the jti it is filed under', () => {
    async function grantBy(
      issuer: SigningIdentity,
      jti: string,
      options?: { methods: Array<DIDMethodResolver> },
    ) {
      return await createCapability({
        signer: issuer,
        payload: { sub: issuer.id, aud: 'did:key:bob', act: '*', res: '*', jti },
        header: undefined,
        ...options,
      })
    }
    const serving = (record: RevocationRecord) => {
      return {
        async add() {},
        async get() {
          return record
        },
      }
    }

    test('a genuine revocation of another jti does not revoke', async () => {
      const issuer = randomIdentity()
      const capA = await grantBy(issuer, 'jti-A')
      const capB = await grantBy(issuer, 'jti-B')
      const revokesA = await createRevocationRecord({ signer: issuer, jti: 'jti-A' })
      const checker = createRevocationChecker({ backend: serving(revokesA) })

      await expect(checker({ token: capB, raw: stringifyToken(capB) })).resolves.toBeUndefined()
      await expect(checker({ token: capA, raw: stringifyToken(capA) })).rejects.toThrow('revoked')
    })

    test('a signed token that is not a revocation does not revoke', async () => {
      const issuer = randomIdentity()
      const capB2 = await grantBy(issuer, 'jti-B2')
      const notARevocation = capB2 as unknown as RevocationRecord
      const checker = createRevocationChecker({ backend: serving(notARevocation) })
      await expect(checker({ token: capB2, raw: stringifyToken(capB2) })).resolves.toBeUndefined()

      const revFalse = (await issuer.signToken({
        payload: {
          jti: 'jti-B2',
          rev: false,
          iat: Math.floor(Date.now() / 1000),
        },
      })) as unknown as RevocationRecord
      await expect(
        createRevocationChecker({ backend: serving(revFalse) })({
          token: capB2,
          raw: stringifyToken(capB2),
        }),
      ).resolves.toBeUndefined()

      const genuine = await createRevocationRecord({ signer: issuer, jti: 'jti-B2' })
      await expect(
        createRevocationChecker({ backend: serving(genuine) })({
          token: capB2,
          raw: stringifyToken(capB2),
        }),
      ).rejects.toThrow('revoked')
    })

    describe('on the denied-key path', () => {
      const liveKid = '#zLiveAuthorityKey'
      const deniedKid = '#zLeakedAuthorityKey'

      function deniedKeyProfile() {
        const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
        const identity = createSigningIdentityForDID({
          alg: 'ML-DSA-65-Ed25519',
          publicKey: compositePublicKey(signingPrivateKey),
          id: profileDID,
          privateKey: signingPrivateKey,
        })
        const keyFor = async ({ did, header }: DIDMethodResolverResolveParams) => {
          if (did !== profileDID) {
            throw new Error(`Unknown DID: ${did}`)
          }
          if (header?.kid != null && header.kid !== liveKid) {
            throw new IssuerKeyNotFoundError({
              message: 'kid names a key the controller does not hold',
            })
          }
          return { alg: 'ML-DSA-65-Ed25519' as const, publicKey: identity.publicKey }
        }
        const resolver: DIDMethodResolver = {
          method: 'kokuin',
          resolve: keyFor,
          resolveHistoric: keyFor,
          resolveDenySet: async () => new Set([deniedKid]),
        }
        return { identity, options: { methods: [resolver] } }
      }

      const signedUnderDeniedKey = async (identity: SigningIdentity, payload: object) => {
        return (await identity.signToken({
          payload: { iat: Math.floor(Date.now() / 1000), ...payload },
          header: { kid: deniedKid },
        })) as unknown as RevocationRecord
      }

      test('a revocation of another jti does not revoke', async () => {
        const { identity, options } = deniedKeyProfile()
        const capB = await grantBy(identity, 'jti-B', options)
        const revokesA = await signedUnderDeniedKey(identity, { jti: 'jti-A', rev: true })
        await expect(
          createRevocationChecker({ backend: serving(revokesA), ...options })({
            token: capB,
            raw: stringifyToken(capB),
          }),
        ).resolves.toBeUndefined()

        const revokesB = await signedUnderDeniedKey(identity, { jti: 'jti-B', rev: true })
        await expect(
          createRevocationChecker({ backend: serving(revokesB), ...options })({
            token: capB,
            raw: stringifyToken(capB),
          }),
        ).rejects.toThrow('revoked')
      })

      test('a token without rev: true does not revoke', async () => {
        const { identity, options } = deniedKeyProfile()
        const capB2 = await grantBy(identity, 'jti-B2', options)
        const noRev = await signedUnderDeniedKey(identity, { jti: 'jti-B2' })
        await expect(
          createRevocationChecker({ backend: serving(noRev), ...options })({
            token: capB2,
            raw: stringifyToken(capB2),
          }),
        ).resolves.toBeUndefined()
      })
    })

    test('an unresolvable own issuer with a record about another jti is not a fault', async () => {
      const signingPrivateKey = deriveCompositeKeyPair({ seed: randomPrivateKey() }).privateKey
      const root = createSigningIdentityForDID({
        alg: 'ML-DSA-65-Ed25519',
        publicKey: compositePublicKey(signingPrivateKey),
        id: profileDID,
        privateKey: signingPrivateKey,
      })
      const capB = await grantBy(root, 'jti-B')
      const revokesA = (await root.signToken({
        payload: {
          jti: 'jti-A',
          rev: true,
          iat: Math.floor(Date.now() / 1000),
        },
      })) as RevocationRecord
      await expect(
        createRevocationChecker({ backend: serving(revokesA) })({
          token: capB,
          raw: stringifyToken(capB),
        }),
      ).resolves.toBeUndefined()

      const revokesB = (await root.signToken({
        payload: {
          jti: 'jti-B',
          rev: true,
          iat: Math.floor(Date.now() / 1000),
        },
      })) as RevocationRecord
      await expect(
        createRevocationChecker({ backend: serving(revokesB) })({
          token: capB,
          raw: stringifyToken(capB),
        }),
      ).rejects.toThrow(UnresolvableIssuerError)
    })
  })

  test('a token whose jti is not a string is refused before the backend is asked', async () => {
    const issuer = randomIdentity()
    const capability = await issuer.signToken({
      payload: { sub: issuer.id, aud: 'did:key:bob', act: '*', res: '*', jti: 7 },
    })
    let asked = false
    const backend = {
      async add() {},
      async get() {
        asked = true
        return undefined
      },
    }
    const raw = stringifyToken(capability)
    await expect(
      createRevocationChecker({ backend })({
        token: decodeSignedToken<CapabilityPayload>(raw),
        raw,
      }),
    ).rejects.toThrow('Invalid token: jti must be a string')
    expect(asked).toBe(false)
  })

  for (const [label, iss] of [
    ['a number', 7],
    ['absent', undefined],
  ] as const) {
    test(`a token whose iss is ${label} is refused before the backend is asked`, async () => {
      const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65-Ed25519', typ: 'JWT' })).toString(
        'base64url',
      )
      const payload = Buffer.from(
        JSON.stringify({
          iss,
          sub: 'did:key:alice',
          aud: 'did:key:bob',
          act: '*',
          res: '*',
          jti: 'j',
        }),
      ).toString('base64url')
      const raw = `${header}.${payload}.AAAA`
      let asked = false
      const backend = {
        async add() {},
        async get() {
          asked = true
          return undefined
        },
      }
      await expect(
        createRevocationChecker({ backend })({
          token: splitToken<CapabilityPayload>(raw),
          raw,
        }),
      ).rejects.toThrow('Invalid token: iss must be a string')
      expect(asked).toBe(false)
    })
  }
})
