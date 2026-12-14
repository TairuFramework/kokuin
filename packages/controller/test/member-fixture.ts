import { createIdentity, decodeMultibase, encodePeer4 } from '@kokuin/token'

import { encodeKey } from '../src/keys.js'

const template = await createIdentity({
  keys: [
    { purpose: 'write', alg: 'EdDSA', privateKey: new Uint8Array(32).fill(91) },
    { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(92) },
    {
      purpose: 'authority',
      alg: 'ML-DSA-65-Ed25519',
      privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
    },
  ],
  didMethod: 'peer:4',
})

export function memberDID(key: string): string {
  if (decodeMultibase(key).length > 35) return `did:key:${key}`
  return encodePeer4({
    ...template.doc,
    verificationMethod: template.doc.verificationMethod?.map((method, index) =>
      index === 0 ? { ...method, publicKeyMultibase: key } : method,
    ),
  }).longForm
}

export type MemberFixture = { did: string; key: string; privateKey: Uint8Array }

export async function createMember(fill: number): Promise<MemberFixture> {
  const privateKey = new Uint8Array(32).fill(fill)
  const identity = await createIdentity({
    keys: [
      { purpose: 'write', alg: 'EdDSA', privateKey },
      { purpose: 'kem', alg: 'X-Wing', privateKey },
      {
        purpose: 'authority',
        alg: 'ML-DSA-65-Ed25519',
        privateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
      },
    ],
    didMethod: 'peer:4',
  })
  return {
    did: identity.longForm,
    key: encodeKey({ alg: 'EdDSA', publicKey: identity.writeKey.publicKey }),
    privateKey,
  }
}
