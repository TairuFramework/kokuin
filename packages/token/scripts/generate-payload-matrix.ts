import { writeFile } from 'node:fs/promises'
import { nobleCrypto } from '@kokuin/crypto'
import { p256 } from '@noble/curves/nist.js'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'

import { getDIDForKey } from '../src/did.ts'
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
const key = new Uint8Array(32).fill(8)
const header = { typ: 'JWT', alg: 'ES256' }
function signES256(iss: string): string {
  const data = `${b64uFromJSON(header)}.${b64uFromJSON({ iss })}`
  const signature = p256.sign(fromUTF(data), key, { format: 'compact', prehash: true, lowS: true })
  return `${data}.${toB64U(signature)}`
}
const controllerDID = 'did:kokuin:matrix'
const fixture = {
  seeds: { write: 31, authority: 32, agreement: 33, classical: 34 },
  doc: device.doc,
  controllerPublicKey: toB64U(authority.publicKey),
  tokens: {
    es: signES256(getDIDForKey({ alg: 'ES256', publicKey: p256.getPublicKey(key) })),
    esController: signES256(controllerDID),
    edController: await token({ key: device.writeKey, iss: controllerDID }),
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
    controller: await token({ key: authority, kid: '#controller', iss: controllerDID }),
  },
}
await writeFile(
  new URL('../test/fixtures/payload-matrix.json', import.meta.url),
  `${JSON.stringify(fixture, null, 2)}\n`,
)
