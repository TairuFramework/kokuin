import { createIdentity } from '@kokuin/token'

export function createKEMRecipient() {
  return createIdentity({
    didMethod: 'peer:4',
    keys: [
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing' },
    ],
  })
}
