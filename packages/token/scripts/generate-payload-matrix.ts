import { writeFile } from 'node:fs/promises'
import { nobleCrypto } from '@kokuin/crypto'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'

import { createDeviceIdentity, createSigningIdentity } from '../src/identity.ts'

const device = await createDeviceIdentity({
  writeSeed: new Uint8Array(32).fill(31),
  authoritySeed: new Uint8Array(32).fill(32),
  agreementSeed: new Uint8Array(32).fill(33),
})
const authority = device.authorityKey
if (authority == null) throw new Error('Missing authority key')
const classical = createSigningIdentity({ privateKey: new Uint8Array(32).fill(34) })
const classicalToken = await classical.signToken({ payload: { value: 'matrix' }, yield: false })
type MatrixTokenParams = {
  key: typeof device.writeKey
  kid?: string
  alg?: string
  iss?: typeof device.longForm
}
async function token({
  key,
  kid,
  alg = key.alg,
  iss = device.longForm,
}: MatrixTokenParams): Promise<string> {
  const header = { typ: 'JWT', alg, ...(kid == null ? {} : { kid }) }
  const data = `${b64uFromJSON(header)}.${b64uFromJSON({ iss, value: 'matrix' })}`
  return `${data}.${toB64U(await nobleCrypto.sign({ alg: key.alg, privateKey: key.privateKey, message: fromUTF(data) }))}`
}
const rows = [
  ['mutation', 'write'],
  ['custody-receipt', 'write'],
  ['rpc', 'write'],
  ['space-envelope', 'write'],
  ['record-op', 'write'],
  ['jwe-wrapper', 'write'],
  ['leaf-cap', 'authority'],
  ['join-cap', 'authority'],
  ['handoff-grant', 'authority'],
  ['access-default', 'authority'],
  ['access-grant', 'authority'],
  ['vault-grantor', 'authority'],
  ['vault-manifest', 'authority'],
  ['ledger-entry', 'authority'],
  ['agent-cap', 'authority'],
  ['cap-revocation', 'authority'],
  ['recovery', 'authority'],
  ['member-epoch', 'authority'],
  ['member-grant', 'authority'],
  ['controller', 'controller'],
].map(([payloadType, signer]) => ({ payloadType, signer }))
const fixture = {
  seeds: { write: 31, authority: 32, agreement: 33, classical: 34 },
  doc: device.doc,
  controllerPublicKey: toB64U(authority.publicKey),
  tokens: {
    write: await token({ key: device.writeKey, kid: device.writeKey.fragment }),
    authority: await token({ key: authority, kid: authority.fragment }),
    wrongKid: await token({ key: authority, kid: device.writeKey.fragment }),
    wrongAlg: await token({ key: authority, kid: authority.fragment, alg: 'EdDSA' }),
    wrongWriteAlg: await token({
      key: device.writeKey,
      kid: device.writeKey.fragment,
      alg: authority.alg,
    }),
    shortWrite: await token({
      key: device.writeKey,
      kid: device.writeKey.fragment,
      iss: device.id,
    }),
    shortAuthority: await token({ key: authority, kid: authority.fragment, iss: device.id }),
    noKidWrite: await token({ key: device.writeKey }),
    noKidAuthority: await token({ key: authority }),
    classical: `${classicalToken.data}.${classicalToken.signature}`,
    controller: await token({ key: authority, kid: '#controller', iss: 'did:kokuin:matrix' }),
  },
  rows,
}
await writeFile(
  new URL('../test/fixtures/payload-matrix.json', import.meta.url),
  `${JSON.stringify(fixture, null, 2)}\n`,
)
