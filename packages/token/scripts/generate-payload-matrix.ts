import { nobleCrypto } from '@kokuin/crypto'
import { writeGoldenJSON } from '@kokuin/test-utils'
import { p256 } from '@noble/curves/nist.js'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'

import { getDIDForKey } from '../src/did.ts'
import { createMultiKeyIdentity, createSigningIdentity } from '../src/identity.ts'

const peer = await createMultiKeyIdentity({
  writeSeed: new Uint8Array(32).fill(31),
  authoritySeed: new Uint8Array(32).fill(32),
  agreementSeed: new Uint8Array(32).fill(33),
})
const authority = peer.authorityKey
if (authority == null) throw new Error('Missing authority key')
const classical = createSigningIdentity({ privateKey: new Uint8Array(32).fill(34) })
const classicalToken = await classical.signToken({ payload: { value: 'matrix' }, yield: false })
type MatrixTokenParams = {
  key: typeof peer.writeKey
  kid?: string
  alg?: string
  iss?: typeof peer.longForm
}
async function token({
  key,
  kid,
  alg = key.alg,
  iss = peer.longForm,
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
  doc: peer.doc,
  controllerPublicKey: toB64U(authority.publicKey),
  tokens: {
    es: signES256(getDIDForKey({ alg: 'ES256', publicKey: p256.getPublicKey(key) })),
    esController: signES256(controllerDID),
    edController: await token({ key: peer.writeKey, iss: controllerDID }),
    write: await token({ key: peer.writeKey, kid: peer.writeKey.fragment }),
    authority: await token({ key: authority, kid: authority.fragment }),
    wrongKid: await token({ key: authority, kid: peer.writeKey.fragment }),
    wrongAlg: await token({ key: authority, kid: authority.fragment, alg: 'EdDSA' }),
    wrongWriteAlg: await token({
      key: peer.writeKey,
      kid: peer.writeKey.fragment,
      alg: authority.alg,
    }),
    shortWrite: await token({
      key: peer.writeKey,
      kid: peer.writeKey.fragment,
      iss: peer.id,
    }),
    shortAuthority: await token({ key: authority, kid: authority.fragment, iss: peer.id }),
    noKidWrite: await token({ key: peer.writeKey }),
    noKidAuthority: await token({ key: authority }),
    classical: `${classicalToken.data}.${classicalToken.signature}`,
    controller: await token({ key: authority, kid: '#controller', iss: controllerDID }),
  },
}
writeGoldenJSON(new URL('../test/fixtures/payload-matrix.json', import.meta.url), fixture)
