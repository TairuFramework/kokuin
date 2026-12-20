import {
  createIdentity,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  type SignedToken,
  stringifyToken,
  verifyToken,
} from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { createInception, didFromInception, keyTarget } from '../src/events.js'
import { createControllerResolver } from '../src/resolver.js'
import { strangerKey } from './two-key-log.js'

const seed = new Uint8Array(32).fill(5)

function forgeToken(iss: string, kid?: string): string {
  return stringifyToken({
    header: { typ: 'JWT', alg: 'EdDSA', ...(kid == null ? {} : { kid }) },
    payload: { iss },
    signature: 'AAAA',
  } as unknown as SignedToken)
}

function thrownBy(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error('expected the verification to reject')
    },
    (error: unknown) => error,
  )
}

describe('classification of a kid naming a key the issuer does not have', () => {
  test('matches did:peer:4 rather than reading as an unresolvable issuer', async () => {
    const { did, log } = await (async () => {
      const inception = await createInception({ seed, profile: 0 })
      return {
        did: didFromInception(inception.event),
        log: [inception],
        controllerKey: inception.event.k[0] as string,
      }
    })()
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })
    const kokuin = await thrownBy(
      verifyToken({
        keyPurpose: 'authority',
        token: forgeToken(did, keyTarget(strangerKey())),
        methods: [resolver],
      }),
    )

    const peer = await createIdentity({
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
    const peer4 = await thrownBy(
      verifyToken({ keyPurpose: 'write', token: forgeToken(peer.longForm, '#nope') }),
    )

    expect((peer4 as Error).message).toMatch(/KidNotFound/)
    expect(isUnresolvableIssuerError(peer4)).toBe(false)
    expect((kokuin as Error).message).toMatch(/kid names a key that is not current/)
    expect(isUnresolvableIssuerError(kokuin)).toBe(false)
    expect(isIssuerKeyNotFoundError(kokuin)).toBe(true)
  })

  test('refuses a kid that carries the full key', async () => {
    const inception = await createInception({ seed, profile: 0 })
    const did = didFromInception(inception.event)
    const resolver = createControllerResolver({
      loadLog: async () => ({ chain: [inception], events: [] }),
    })
    for (const resolve of [resolver.resolve, resolver.resolveHistoric]) {
      if (resolve === undefined) throw new Error('historic resolver missing')
      const error = await thrownBy(
        resolve({ did, header: { keyPurpose: 'authority', kid: `#${inception.event.k[0]}` } }),
      )
      expect(isIssuerKeyNotFoundError(error)).toBe(true)
    }
  })

  test('a non-fragment kid classifies the same way', async () => {
    const { did, log, controllerKey } = await (async () => {
      const inception = await createInception({ seed, profile: 0 })
      return {
        did: didFromInception(inception.event),
        log: [inception],
        controllerKey: inception.event.k[0] as string,
      }
    })()
    const resolver = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })

    const thrown = await thrownBy(
      verifyToken({
        keyPurpose: 'authority',
        token: forgeToken(did, controllerKey),
        methods: [resolver],
      }),
    )
    expect((thrown as Error).message).toMatch(/kid is not a key fragment/)
    expect(isUnresolvableIssuerError(thrown)).toBe(false)
  })

  test('the controller keeps its genuinely unresolvable failures unresolvable', async () => {
    const { did, log } = await (async () => {
      const inception = await createInception({ seed, profile: 0 })
      return {
        did: didFromInception(inception.event),
        log: [inception],
        controllerKey: inception.event.k[0] as string,
      }
    })()

    const unknown = createControllerResolver({ loadLog: async () => undefined })
    expect(
      isUnresolvableIssuerError(
        await thrownBy(
          verifyToken({ keyPurpose: 'authority', token: forgeToken(did), methods: [unknown] }),
        ),
      ),
    ).toBe(true)
    expect(
      isUnresolvableIssuerError(
        await thrownBy(
          verifyToken({
            keyPurpose: 'authority',
            token: forgeToken(did, '#z6Mkanything'),
            methods: [unknown],
          }),
        ),
      ),
    ).toBe(true)

    const wrongLog = createControllerResolver({ loadLog: async () => ({ chain: log, events: [] }) })
    expect(
      isUnresolvableIssuerError(
        await thrownBy(
          verifyToken({
            keyPurpose: 'authority',
            token: forgeToken('did:kokuin:zWRONG'),
            methods: [wrongLog],
          }),
        ),
      ),
    ).toBe(true)
  })
})
