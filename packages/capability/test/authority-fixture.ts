import { deriveCompositeKeyPair, signatureAlgorithms } from '@kokuin/crypto'
import {
  createSigningIdentityForDID,
  encodeMultibase,
  encodePeer4,
  type OwnIdentity,
} from '@kokuin/token'
import { ed25519 } from '@noble/curves/ed25519.js'
import { randomBytes } from '@noble/hashes/utils.js'

import peerFixtures from '../../token/test/fixtures/multi-key-documents.json' with { type: 'json' }

export type AuthorityIdentity = OwnIdentity & { signAuthorityToken: OwnIdentity['signToken'] }

export function authorityIdentity({
  privateKey: seed = randomBytes(32),
}: {
  privateKey?: Uint8Array
} = {}): AuthorityIdentity {
  const fixture = peerFixtures[0]
  if (fixture == null) throw new Error('Missing multi-key document')
  const doc = structuredClone(fixture.doc)
  const descriptor = signatureAlgorithms.get('ML-DSA-65-Ed25519')
  if (descriptor == null) throw new Error('Missing composite algorithm')
  const { privateKey, publicKey } = deriveCompositeKeyPair({ seed })
  doc.verificationMethod[0] = {
    id: '#key-0',
    type: 'Multikey',
    publicKeyMultibase: encodeMultibase(new Uint8Array([0xed, 1, ...ed25519.getPublicKey(seed)])),
  }
  doc.verificationMethod[2] = {
    id: '#key-2',
    type: 'Multikey',
    publicKeyMultibase: encodeMultibase(new Uint8Array([...descriptor.multicodec, ...publicKey])),
  }
  const { longForm: id } = encodePeer4(doc)
  const signer = createSigningIdentityForDID({
    id,
    alg: 'ML-DSA-65-Ed25519',
    publicKey,
    privateKey,
  })
  const signAuthorityToken: OwnIdentity['signToken'] = (params) =>
    signer.signToken({ ...params, header: { ...params.header, kid: '#key-2' } })
  return { ...signer, privateKey, signToken: signAuthorityToken, signAuthorityToken }
}
