import { DIDDocumentMissingError, resolveKidOrAuth, UnresolvableIssuerError } from './did.js'
import type {
  DIDMethodResolver,
  DIDMethodResolverResolveParams,
  ResolvedSigningKey,
} from './method.js'
import { getPeer4ShortForm, isPeer4, validatePeer4LongForm } from './peer4.js'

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
    if (!isPeer4(did) || getPeer4ShortForm(did) !== did) {
      throw new UnresolvableIssuerError({ message: `Expected did:peer:4 short form: ${did}` })
    }
    const longForm = await load(did)
    if (longForm === undefined) throw new DIDDocumentMissingError(did)
    const { shortForm, doc } = validatePeer4LongForm(longForm)
    if (shortForm !== did) {
      throw new UnresolvableIssuerError({ message: 'DID document short form mismatch' })
    }
    if (header.payloadType == null) throw new Error('Missing payload type')
    const [alg, publicKey] = resolveKidOrAuth(doc, {
      kid: header.kid,
      alg: header.alg,
      payloadType: header.payloadType,
    })
    return { alg, publicKey }
  }
  return { method: 'peer', resolve, resolveHistoric: resolve }
}
