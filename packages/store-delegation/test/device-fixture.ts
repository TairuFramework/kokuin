import { createDeviceIdentity, type MultiKeyIdentity } from '@kokuin/token'
import { randomBytes } from '@noble/hashes/utils.js'

export function deviceIdentity(): Promise<MultiKeyIdentity> {
  return createDeviceIdentity({
    writeSeed: randomBytes(32),
    authoritySeed: randomBytes(32),
    agreementSeed: randomBytes(32),
  })
}
