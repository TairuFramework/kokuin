import type { DIDMethodResolverResolveParams } from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { describe, expect, test } from 'vitest'

import {
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  resolveIssuerWithDoc,
} from '../src/did.js'
import { type DIDMethodResolver, findMethodResolver } from '../src/method.js'
import { encodeMultibase } from '../src/multibase.js'
import { encodePeer4 } from '../src/peer4.js'
import { withDeviceKeys } from './device-fixture.js'

const publicKey = new Uint8Array(32).fill(7)

const kokuinResolver: DIDMethodResolver = {
  method: 'kokuin',
  resolve: async ({ did }: DIDMethodResolverResolveParams) => {
    if (did !== 'did:kokuin:zABC') {
      throw new Error(`Unknown DID: ${did}`)
    }
    return { alg: 'EdDSA', publicKey }
  },
}

describe('findMethodResolver()', () => {
  test('matches on the method segment', () => {
    expect(findMethodResolver({ registry: [kokuinResolver], did: 'did:kokuin:zABC' })).toBe(
      kokuinResolver,
    )
  })

  test('returns undefined for an unregistered method', () => {
    expect(findMethodResolver({ registry: [kokuinResolver], did: 'did:example:1' })).toBeUndefined()
  })

  test('returns undefined for a malformed DID rather than throwing', () => {
    expect(findMethodResolver({ registry: [kokuinResolver], did: 'not-a-did' })).toBeUndefined()
  })

  test('does not match a method that is only a prefix of the registered one', () => {
    expect(
      findMethodResolver({ registry: [kokuinResolver], did: 'did:kokuinx:zABC' }),
    ).toBeUndefined()
  })
})

describe('DIDMethodResolver.resolveAgreementKey', () => {
  test('is optional -- a resolver may omit it entirely', () => {
    const resolverWithoutAgreement: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => ({ alg: 'EdDSA', publicKey }),
    }
    expect(resolverWithoutAgreement.resolveAgreementKey).toBeUndefined()
  })

  test('resolves the agreement key set when the method supports it', async () => {
    const agreementKey = new Uint8Array(1216).fill(9)
    const resolverWithAgreement: DIDMethodResolver = {
      method: 'kokuin',
      resolve: async () => ({ alg: 'EdDSA', publicKey }),
      resolveAgreementKey: async () => [
        { alg: 'X-Wing', publicKey: agreementKey, encoded: 'test-key' },
      ],
    }
    const keys = await resolverWithAgreement.resolveAgreementKey?.('did:kokuin:zABC')
    expect(keys).toEqual([{ alg: 'X-Wing', publicKey: agreementKey, encoded: 'test-key' }])
  })
})

describe('DIDMethodResolver.resolveHistoric', () => {
  const historicKey = new Uint8Array(32).fill(11)
  const bothMembers: DIDMethodResolver = {
    method: 'kokuin',
    resolve: async () => ({ alg: 'EdDSA', publicKey }),
    resolveHistoric: async () => ({ alg: 'EdDSA', publicKey: historicKey }),
  }

  test('the default asks `resolve`, never `resolveHistoric`', async () => {
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [bothMembers],
    })
    expect(result.publicKey).toEqual(publicKey)
  })

  test('`historic: true` asks `resolveHistoric`, and nothing else does', async () => {
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [bothMembers],
      historic: true,
    })
    expect(result.publicKey).toEqual(historicKey)
    const off = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [bothMembers],
      historic: false,
    })
    expect(off.publicKey).toEqual(publicKey)
  })

  test('a resolver that omits it refuses the historic ask rather than falling back', async () => {
    await expect(
      resolveIssuerWithDoc({
        payloadType: 'mutation',
        iss: 'did:kokuin:zABC',
        header: {},
        resolver: undefined,
        methods: [kokuinResolver],
        historic: true,
      }),
    ).rejects.toThrow(/cannot resolve historic keys/)
    const control = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [kokuinResolver],
    })
    expect(control.publicKey).toEqual(publicKey)
  })

  test('the refusal is an UnresolvableIssuerError — "could not check", not "checked and bad"', async () => {
    const error = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [kokuinResolver],
      historic: true,
    }).then(
      () => undefined,
      (cause: unknown) => cause,
    )
    expect(isUnresolvableIssuerError(error)).toBe(true)
    expect(isIssuerKeyNotFoundError(error)).toBe(false)
  })

  test('`did:key` ignores the mode entirely — its key is in the identifier', async () => {
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
    const historic = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: did,
      header: {},
      resolver: undefined,
      methods: undefined,
      historic: true,
    })
    const current = await resolveIssuerWithDoc({ payloadType: 'mutation', iss: did })
    expect(historic.publicKey).toEqual(current.publicKey)
  })
})

describe('resolveIssuerWithDoc() with an injected method', () => {
  test('delegates an unknown method to its resolver', async () => {
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: 'did:kokuin:zABC',
      header: {},
      resolver: undefined,
      methods: [kokuinResolver],
    })
    expect(result.alg).toBe('EdDSA')
    expect(result.publicKey).toEqual(publicKey)
  })

  test('still resolves did:key without any registry', async () => {
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
    const result = await resolveIssuerWithDoc({ payloadType: 'mutation', iss: did })
    expect(result.alg).toBe('EdDSA')
    expect(result.publicKey.length).toBe(32)
  })

  test('a registered method cannot override the built-in did:key path', async () => {
    const override: DIDMethodResolver = {
      method: 'key',
      resolve: async () => ({ alg: 'EdDSA', publicKey }),
    }
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'
    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: did,
      header: {},
      resolver: undefined,
      methods: [override],
    })
    expect(result).toEqual(await resolveIssuerWithDoc({ payloadType: 'mutation', iss: did }))
  })

  test('an unknown method with no registry reports the DID, not a codec error', async () => {
    await expect(
      resolveIssuerWithDoc({ payloadType: 'mutation', iss: 'did:kokuin:zABC' }),
    ).rejects.toThrow(/did:kokuin:zABC/)
  })

  test('a long-form peer4 document takes precedence over a registered method', async () => {
    const priv = ed25519.utils.randomSecretKey()
    const embeddedPub = ed25519.getPublicKey(priv)
    const ed25519Codec = new Uint8Array([0xed, 0x01])
    const taggedPub = new Uint8Array(ed25519Codec.length + embeddedPub.length)
    taggedPub.set(ed25519Codec, 0)
    taggedPub.set(embeddedPub, ed25519Codec.length)
    const publicKeyMultibase = encodeMultibase(taggedPub)
    const { longForm } = encodePeer4(
      withDeviceKeys({
        '@context': ['https://www.w3.org/ns/did/v1'],
        verificationMethod: [{ id: '#key-0', type: 'Multikey', publicKeyMultibase }],
        authentication: ['#key-0'],
      }),
    )

    const override: DIDMethodResolver = {
      method: 'peer',
      resolve: async () => ({ alg: 'EdDSA', publicKey }),
    }

    const result = await resolveIssuerWithDoc({
      payloadType: 'mutation',
      iss: longForm,
      header: { kid: '#key-0' },
      resolver: undefined,
      methods: [override],
    })
    expect(result.publicKey).toEqual(embeddedPub)
    expect(result.publicKey).not.toEqual(publicKey)
  })
})
