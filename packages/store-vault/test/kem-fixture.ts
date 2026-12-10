import { createIdentity, createPeer4DocumentMethod } from '@kokuin/token'

export const kemDocuments = new Map<string, string>()

export const kemMethods = [
  createPeer4DocumentMethod({ load: async (did) => kemDocuments.get(did) }),
]

export async function createKEMRecipient() {
  const identity = await createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing' },
    ],
  })
  kemDocuments.set(identity.id, identity.longForm)
  return identity
}
