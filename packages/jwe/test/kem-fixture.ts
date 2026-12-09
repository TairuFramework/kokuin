import { createIdentity } from '@kokuin/token'

export function createKEMRecipient() {
  return createIdentity({
    keys: [
      { purpose: 'sig', alg: 'EdDSA' },
      { purpose: 'kem', alg: 'X-Wing', privateKey: new Uint8Array(32).fill(23) },
    ],
    didMethod: 'peer:4',
  })
}
