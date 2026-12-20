import { DIDDocumentMissingError, resolveKidOrAuth, UnresolvableIssuerError } from './did.js'
import { isShortDeviceDID } from './identifiers.js'
import type {
  DIDMethodResolver,
  DIDMethodResolverResolveParams,
  ResolvedSigningKey,
} from './method.js'
import { validatePeer4LongForm } from './peer4.js'

export type Peer4DocumentLoader = (shortForm: string) => Promise<string | undefined>

export function createPeer4DocumentMethod({
  load,
}: {
  load: Peer4DocumentLoader
}): DIDMethodResolver {
  const resolve = async ({
    did,
    header,
  }: DIDMethodResolverResolveParams): Promise<ResolvedSigningKey> => {
    if (!isShortDeviceDID(did)) {
      throw new UnresolvableIssuerError({ message: `Expected did:peer:4 short form: ${did}` })
    }
    const longForm = await load(did)
    if (longForm === undefined) throw new DIDDocumentMissingError(did)
    const { shortForm, doc } = validatePeer4LongForm(longForm)
    if (shortForm !== did) {
      throw new UnresolvableIssuerError({ message: 'DID document short form mismatch' })
    }

    const [alg, publicKey] = resolveKidOrAuth(doc, {
      kid: header.kid,
      alg: header.alg,
      keyPurpose: header.keyPurpose,
    })
    return { alg, publicKey }
  }
  return { method: 'peer', resolve, resolveHistoric: resolve }
}
