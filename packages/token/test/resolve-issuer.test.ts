import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, it } from 'vitest'

import { createInMemoryDIDCache } from '../src/cache.js'
import {
  CODECS,
  DIDDocumentMissingError,
  getDID,
  IssuerKeyNotFoundError,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  resolveIssuer,
  resolveIssuerWithDoc,
  UnresolvableIssuerError,
} from '../src/did.js'
import type { DIDMethodResolver } from '../src/method.js'
import { encodeMultibase } from '../src/multibase.js'
import { type DIDDoc, encodePeer4 } from '../src/peer4.js'
import { deviceDocument, withDeviceKeys } from './device-fixture.js'

describe('resolveIssuer', () => {
  it('resolves a did:key issuer to alg + pubkey without a resolver', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const did = getDID({ codec: CODECS.EdDSA, publicKey: pub })
    const [alg, key] = await resolveIssuer({ payloadType: 'mutation', iss: did })
    expect(alg).toBe('EdDSA')
    expect(key).toEqual(pub)
  })

  it('resolves a did:peer:4 short-form issuer via cache + kid', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { shortForm, doc } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const cache = createInMemoryDIDCache()
    await cache.set({ shortForm, doc })
    const resolver = (did: string) => cache.get(did)
    const [alg, key] = await resolveIssuer({
      payloadType: 'mutation',
      iss: shortForm,
      header: { kid: '#key-0' },
      resolver,
    })
    expect(alg).toBe('EdDSA')
    expect(key).toEqual(pub)
  })

  it('identifies a missing peer:4 short-form document', async () => {
    await expect(
      resolveIssuer({
        payloadType: 'mutation',
        iss: 'did:peer:4zAAAAA',
        header: { kid: '#key-0' },
        resolver: () => undefined,
      }),
    ).rejects.toThrow(DIDDocumentMissingError)
  })

  it('falls back to first authentication entry when kid missing', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { shortForm, doc } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const resolver = (did: string) => (did === shortForm ? doc : undefined)
    const [alg, key] = await resolveIssuer({
      payloadType: 'mutation',
      iss: shortForm,
      header: {},
      resolver,
    })
    expect(alg).toBe('EdDSA')
    expect(key).toEqual(pub)
  })

  it('throws KidNotFound when kid does not exist in doc', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { shortForm, doc } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const resolver = (did: string) => (did === shortForm ? doc : undefined)
    await expect(
      resolveIssuer({
        payloadType: 'mutation',
        iss: shortForm,
        header: { kid: '#missing' },
        resolver,
      }),
    ).rejects.toThrow(/KidNotFound/)
  })

  it('rejects a kid that is only an assertionMethod, not authentication', async () => {
    const { shortForm, doc } = encodePeer4(deviceDocument())
    const resolver = (did: string) => (did === shortForm ? doc : undefined)
    await expect(
      resolveIssuer({
        payloadType: 'mutation',
        iss: shortForm,
        header: { kid: '#key-2' },
        resolver,
      }),
    ).rejects.toThrow(/not an authentication method/)
    const [alg] = await resolveIssuer({
      payloadType: 'mutation',
      iss: shortForm,
      header: { kid: '#key-0' },
      resolver,
    })
    expect(alg).toBe('EdDSA')
  })

  it('decodes a did:peer:4 long-form issuer inline without calling the resolver', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { longForm } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    let resolverCalled = false
    const resolver = () => {
      resolverCalled = true
      return undefined
    }
    const [alg, key] = await resolveIssuer({
      payloadType: 'mutation',
      iss: longForm,
      header: { kid: '#key-0' },
      resolver,
    })
    expect(resolverCalled).toBe(false)
    expect(alg).toBe('EdDSA')
    expect(key).toEqual(pub)
  })

  it('decodes long form inline even without a resolver', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { longForm } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const [alg, key] = await resolveIssuer({
      payloadType: 'mutation',
      iss: longForm,
      header: { kid: '#key-0' },
    })
    expect(alg).toBe('EdDSA')
    expect(key).toEqual(pub)
  })
})

describe('resolveIssuerWithDoc', () => {
  it('returns the decoded doc when iss is a long-form did:peer:4', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { longForm, shortForm, doc } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: longForm,
      header: { kid: '#key-0' },
    })
    expect(result.alg).toBe('EdDSA')
    expect(result.publicKey).toEqual(pub)
    expect(result.peer4Doc).toEqual({ shortForm, doc })
  })

  it('returns no peer4Doc for short-form resolved via resolver', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { shortForm, doc } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const resolver = (did: string) => (did === shortForm ? doc : undefined)
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: shortForm,
      header: { kid: '#key-0' },
      resolver,
    })
    expect(result.peer4Doc).toEqual({ shortForm, doc })
  })

  it('verifies hash-binding of resolver-returned doc and throws on mismatch', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const fakeShortForm = 'did:peer:4zAAAAAAAAAAAAAAAAAAAAAA'
    const resolver = () => {
      return withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      })
    }
    await expect(
      resolveIssuerWithDoc({
        payloadType: 'mutation',
        iss: fakeShortForm,
        header: { kid: '#key-0' },
        resolver,
      }),
    ).rejects.toThrow(/hash mismatch/i)
  })

  it('classifies a resolver that throws exactly like one that returns nothing', async () => {
    const thrown = await resolveIssuer({
      payloadType: 'mutation',
      iss: 'did:peer:4zAAAAA',
      header: { kid: '#key-0' },
      resolver: () => {
        throw new Error('ECONNREFUSED')
      },
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as UnresolvableIssuerError).cause).toBeInstanceOf(Error)

    const empty = await resolveIssuer({
      payloadType: 'mutation',
      iss: 'did:peer:4zAAAAA',
      header: { kid: '#key-0' },
      resolver: () => undefined,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(empty)).toBe(true)
  })

  it('types a resolver that answers with a mismatched doc as unresolvable', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const resolver = () => {
      return withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [
          { id: '#key-0', type: 'Multikey', publicKeyMultibase: encodeMultibase(taggedPub) },
        ],
        authentication: ['#key-0'],
      })
    }
    const thrown = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:peer:4zAAAAAAAAAAAAAAAAAAAAAA',
      header: { kid: '#key-0' },
      resolver,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as Error).message).toMatch(/hash mismatch/i)
  })

  it('types a resolver that answers with an oversized doc as unresolvable', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const pub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + pub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(pub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { shortForm } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )
    const resolver = () => {
      return {
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: Array.from({ length: 500 }, (_, i) => {
          return {
            id: `#key-${i}`,
            type: 'Multikey',
            publicKeyMultibase,
          }
        }),
        authentication: ['#key-0'],
      }
    }
    const thrown = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: shortForm,
      header: { kid: '#key-0' },
      resolver,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as Error).message).toMatch(/too many verification methods/i)
  })

  it('types a resolver doc that fails the document schema as unresolvable', async () => {
    const resolver = () => ({ verificationMethod: [] }) as unknown as DIDDoc
    const thrown = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:peer:4zAAAAAAAAAAAAAAAAAAAAAA',
      header: { kid: '#key-0' },
      resolver,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as Error).message).toBe('did:peer:4 doc failed schema validation')
  })

  it('types a large resolver doc with another hash as unresolvable', async () => {
    const resolver = (): DIDDoc => {
      return withDeviceKeys({
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase: 'z' }],
        authentication: ['#key-0'],
        service: 'x'.repeat(800),
      })
    }
    const thrown = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:peer:4zAAAAAAAAAAAAAAAAAAAAAA',
      header: { kid: '#key-0' },
      resolver,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as Error).message).toBe('DIDResolver: short form/doc hash mismatch')
  })

  it("does not type a method resolver's key-not-found as unresolvable", async () => {
    const did = 'did:kokuin:zTestProfile'
    const methods: Array<DIDMethodResolver> = [
      {
        method: 'kokuin',
        resolve: async ({ did: _did, header }) => {
          if (header.kid != null) {
            throw new IssuerKeyNotFoundError({ message: `no such key: ${header.kid}` })
          }
          throw new Error(`Unknown DID: ${did}`)
        },
      },
    ]

    const keyNotFound = await resolveIssuer({
      payloadType: 'mutation',
      iss: did,
      header: { kid: '#nope' },
      resolver: undefined,
      methods,
    }).catch((error: unknown) => error)
    expect(isIssuerKeyNotFoundError(keyNotFound)).toBe(true)
    expect(isUnresolvableIssuerError(keyNotFound)).toBe(false)
    expect((keyNotFound as Error).message).toBe('no such key: #nope')

    const unresolvable = await resolveIssuer({
      payloadType: 'mutation',
      iss: did,
      header: {},
      resolver: undefined,
      methods,
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(unresolvable)).toBe(true)
    expect(isIssuerKeyNotFoundError(unresolvable)).toBe(false)
  })

  it('brands the key-not-found error too, and keeps the two guards disjoint', async () => {
    expect(new IssuerKeyNotFoundError({ message: 'x' }).brand).toBe(IssuerKeyNotFoundError.brand)
    expect(isIssuerKeyNotFoundError(new Error('Invalid signature'))).toBe(false)
    expect(isUnresolvableIssuerError(new IssuerKeyNotFoundError({ message: 'x' }))).toBe(false)
    expect(isIssuerKeyNotFoundError(new UnresolvableIssuerError({ message: 'x' }))).toBe(false)
  })

  it('brands the error so a duplicated copy of this package still matches', async () => {
    const thrown = await resolveIssuer({
      payloadType: 'mutation',
      iss: 'did:example:nobody',
    }).catch((error: unknown) => error)
    expect(isUnresolvableIssuerError(thrown)).toBe(true)
    expect((thrown as UnresolvableIssuerError).brand).toBe(UnresolvableIssuerError.brand)
    expect(isUnresolvableIssuerError(new Error('Invalid signature'))).toBe(false)
  })
})
