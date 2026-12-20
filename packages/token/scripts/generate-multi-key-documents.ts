import { writeGoldenJSON } from '@kokuin/test-utils'

import { createMultiKeyIdentity } from '../src/identity.ts'
import { decodeMultibase, encodeMultibase } from '../src/multibase.ts'
import fixtures from '../test/fixtures/multi-key-documents.json' with { type: 'json' }

const identity = await createMultiKeyIdentity({
  writeSeed: new Uint8Array(32).fill(1),
  agreementSeed: new Uint8Array(32).fill(2),
  authoritySeed: new Uint8Array(32).fill(3),
})
const valid = fixtures[0]
const authority = identity.authorityKey
if (!valid?.expected || !authority) throw new Error('Missing authority vector')
const previous = Buffer.from(valid.expected.authority, 'hex')
const next = Buffer.from(authority.publicKey)
for (const { doc } of fixtures) {
  for (const method of doc.verificationMethod) {
    const bytes = Buffer.from(decodeMultibase(method.publicKeyMultibase))
    const offset = bytes.indexOf(previous.subarray(0, -32))
    if (offset === -1) continue
    const length = bytes.subarray(offset).equals(previous) ? next.length : next.length - 32
    next.copy(bytes, offset, 0, length)
    method.publicKeyMultibase = encodeMultibase(bytes)
  }
}
valid.expected.authority = next.toString('hex')
writeGoldenJSON(new URL('../test/fixtures/multi-key-documents.json', import.meta.url), fixtures)
