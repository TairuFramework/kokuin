import {
  createIdentity,
  createInMemoryDIDCache,
  DIDDocumentMissingError,
  type MultiKeyIdentity,
  stringifyToken,
} from '@kokuin/token'
import { describe, expect, it } from 'vitest'

import type { CapabilityPayload } from '../src/index.js'
import { checkCapability, createCapability, type DelegationChainOptions } from '../src/index.js'

async function makePeer4(): Promise<MultiKeyIdentity> {
  return await createIdentity({
    keys: [
      { purpose: 'write', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(41) },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
    didMethod: 'peer:4',
  })
}

describe('Gate 2 — peer4 delegation matrix', () => {
  it('self-rooted capabilities embed by default and support a resolved short issuer', async () => {
    const owner = await makePeer4()
    const reader = await makePeer4()
    const payload = { sub: owner.id, aud: reader.id, act: 'blob/read', res: 'blob/example' }
    const embedded = await createCapability({ signer: owner, payload })
    expect(embedded.payload.iss).toBe(owner.longForm)
    const compact = await createCapability({ signer: owner, payload, embedLongForm: false })
    expect(compact.payload.iss).toBe(owner.id)
    const invocation = await reader.signToken({
      payload: { sub: owner.id, cap: [stringifyToken(compact)] },
    })
    const permission = { act: 'blob/read', res: 'blob/example' }
    await expect(checkCapability({ permission, payload: invocation.payload })).rejects.toThrow(
      `Unknown DID: ${owner.id}`,
    )
    await expect(
      checkCapability({ permission, payload: invocation.payload, resolver: () => undefined }),
    ).rejects.toThrow(DIDDocumentMissingError)
    await expect(
      checkCapability({
        permission,
        payload: invocation.payload,
        resolver: (did) => (did === owner.id ? owner.doc : undefined),
      }),
    ).resolves.toBeUndefined()
  })

  it('2a: root long-form, leaf short-form, single hop verifies', async () => {
    const alice = await makePeer4()
    const bob = await makePeer4()
    const aToB = await alice.signAuthorityToken({
      payload: { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      embedLongForm: true,
    })
    expect(aToB.payload.iss).toBe(alice.longForm)
    const leaf = await bob.signToken({
      payload: { sub: alice.id, prc: 'foo', cap: [stringifyToken(aToB)] },
      embedLongForm: false,
    })
    expect(leaf.payload.iss).toBe(bob.id)
    const cache = createInMemoryDIDCache()
    const options: DelegationChainOptions = { cache }
    await expect(
      checkCapability({
        permission: { act: 'foo', res: alice.id },
        payload: leaf.payload,
        ...options,
      }),
    ).resolves.toBeUndefined()
    expect(await cache.get(alice.id)).toBeDefined()
  })

  it('2b: root short-form (pre-cached), leaf long-form, single hop verifies', async () => {
    const alice = await makePeer4()
    const bob = await makePeer4()
    const aToB = await alice.signAuthorityToken({
      payload: { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      embedLongForm: false,
    })
    expect(aToB.payload.iss).toBe(alice.id)
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm: alice.id, doc: alice.doc })
    const leaf = await bob.signToken({
      payload: { sub: alice.id, prc: 'foo', cap: [stringifyToken(aToB)] },
      embedLongForm: true,
    })
    expect(leaf.payload.iss).toBe(bob.longForm)
    await expect(
      checkCapability({
        permission: { act: 'foo', res: alice.id },
        payload: leaf.payload,
        cache,
      }),
    ).resolves.toBeUndefined()
    expect(await cache.get(alice.id)).toBeDefined()
  })

  it('2c: 3-hop chain with mixed forms verifies and populates cache transitively', async () => {
    const alice = await makePeer4()
    const bob = await makePeer4()
    const carol = await makePeer4()
    const aToB = await alice.signAuthorityToken({
      payload: { sub: alice.id, aud: bob.id, act: 'foo', res: alice.id },
      embedLongForm: true,
    })
    const bToC = await bob.signAuthorityToken({
      payload: { sub: alice.id, aud: carol.id, act: 'foo', res: alice.id },
      embedLongForm: true,
    })
    const leaf = await carol.signToken({
      payload: {
        sub: alice.id,
        prc: 'foo',
        cap: [stringifyToken(bToC), stringifyToken(aToB)],
      },
      embedLongForm: true,
    })
    const cache = createInMemoryDIDCache()
    await expect(
      checkCapability({
        permission: { act: 'foo', res: alice.id },
        payload: leaf.payload,
        cache,
      }),
    ).resolves.toBeUndefined()
    expect(await cache.get(alice.id)).toBeDefined()
    expect(await cache.get(bob.id)).toBeDefined()
  })

  it('2e: did:key authority delegation is refused', async () => {
    const alice = await createIdentity({
      keys: [{ purpose: 'write', alg: 'EdDSA' }],
      didMethod: 'key',
    })
    const bob = await createIdentity({
      keys: [{ purpose: 'write', alg: 'EdDSA' }],
      didMethod: 'key',
    })
    const aToB = await alice.signToken({
      payload: {
        sub: alice.id,
        aud: bob.id,
        act: 'foo',
        res: alice.id,
      },
    })
    const leaf = await bob.signToken({
      payload: {
        sub: alice.id,
        prc: 'foo',
        cap: [stringifyToken(aToB)],
      },
    })
    await expect(
      checkCapability({ permission: { act: 'foo', res: alice.id }, payload: leaf.payload }),
    ).rejects.toThrow('Authority payload requires a did:peer:4 or controller issuer')
  })

  it('2f: capability token with iss=long, sub=short of same peer4 identity short-circuits self-issued', async () => {
    const alice = await makePeer4()
    const cap = await alice.signToken({
      payload: { sub: alice.id, act: 'foo', res: alice.id },
      embedLongForm: true,
    })
    expect(cap.payload.iss).toBe(alice.longForm)
    expect(cap.payload.sub).toBe(alice.id)
    await expect(
      checkCapability({ permission: { act: 'foo', res: alice.id }, payload: cap.payload }),
    ).resolves.toBeUndefined()
  })

  it('2f: payload with iss=alice, sub=bob (different identities) does NOT short-circuit', async () => {
    const alice = await makePeer4()
    const bob = await makePeer4()
    const payload = {
      iss: alice.id,
      sub: bob.id,
    } as unknown as CapabilityPayload
    await expect(
      checkCapability({ permission: { act: 'foo', res: alice.id }, payload }),
    ).rejects.toThrow(/no capability|Invalid payload/i)
  })
})
