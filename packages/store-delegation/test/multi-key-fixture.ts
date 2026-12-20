import { createMultiKeyIdentity, type MultiKeyIdentity } from '@kokuin/token'
import { randomBytes } from '@noble/hashes/utils.js'

export function multiKeyIdentity(): Promise<MultiKeyIdentity> {
  return createMultiKeyIdentity({
    writeSeed: randomBytes(32),
    authoritySeed: randomBytes(32),
    agreementSeed: randomBytes(32),
  })
}
