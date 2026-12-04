import {
  agreementAlgorithms,
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithmName,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { base58 } from '@scure/base'
import { concatBytes, equalBytes } from '@sozai/bytes'

import type { DIDResolver } from './cache.js'
import { findMethodResolver, type MethodRegistry, type ResolvedSigningKey } from './method.js'
import { decodeMultibase } from './multibase.js'
import type { DIDDoc, VerificationMethod } from './peer4.js'
import {
  assertDocWithinMaxSize,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4,
} from './peer4.js'
import type { DIDString } from './types.js'

export type UnresolvableIssuerErrorParams = { message: string; options?: ErrorOptions }
export type IssuerKeyNotFoundErrorParams = { message: string; options?: ErrorOptions }

/** Multicodec prefixes form part of the published `did:key` wire format. */
export const CODECS = Object.fromEntries(
  SIGNATURE_ALGORITHM_DESCRIPTORS.map(({ name, multicodec }) => [name, multicodec]),
) as Record<SignatureAlgorithmName, Uint8Array> & Record<'ES256' | 'EdDSA', Uint8Array>

const PREFIX = 'did:key:z'

/**
 * Split multicodec-prefixed key bytes into their algorithm and the raw public key, or `null` when
 * the prefix names no algorithm this package knows.
 *
 * The decoder half of the `cnf.kid` wire format — see {@link CODECS}.
 */
export function getAlgorithmAndPublicKey(
  bytes: Uint8Array,
): [SignatureAlgorithmName, Uint8Array] | null {
  const split = signatureAlgorithms.splitMulticodec(bytes)
  return split == null ? null : [split.descriptor.name, new Uint8Array(split.publicKey)]
}

/** @internal */
export type GetDIDParams = { codec: Uint8Array; publicKey: Uint8Array }

export function getDID({ publicKey, codec }: GetDIDParams): DIDString {
  const bytes = concatBytes([codec, publicKey])
  return `${PREFIX}${base58.encode(bytes)}`
}

/**
 * The signature algorithm and raw public key a `did:key` identifier carries. Throws when the string
 * is not a `did:key`, its encoded form is implausibly long, or the codec names no supported
 * algorithm.
 *
 * Resolved signing keys support credential key checks.
 */
export function getSignatureInfo(did: string): [SignatureAlgorithmName, Uint8Array] {
  const { alg, publicKey } = readDIDKey({ did })
  return [alg, publicKey]
}

export type GetDIDForKeyParams = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  algorithms?: SignatureAlgorithms
}

export function getDIDForKey({
  alg,
  publicKey,
  algorithms = signatureAlgorithms,
}: GetDIDForKeyParams): DIDString {
  const descriptor = algorithms.get(alg)
  if (descriptor == null) throw new Error('Unsupported DID signature codec')
  return getDID({ codec: descriptor.multicodec, publicKey })
}

export type ReadDIDKeyParams = { did: string; algorithms?: SignatureAlgorithms }

export function readDIDKey({
  did,
  algorithms = signatureAlgorithms,
}: ReadDIDKeyParams): ResolvedSigningKey {
  if (!did.startsWith(PREFIX)) throw new Error('Invalid DID format')
  const encoded = did.slice(PREFIX.length)
  // Bound before the O(n^2) base58 decode.
  if (encoded.length > algorithms.maxEncodedKey)
    throw new Error('Invalid DID format: key too large')
  const split = algorithms.splitMulticodec(base58.decode(encoded))
  if (split == null) throw new Error('Unsupported DID signature codec')
  if (split.publicKey.length !== split.descriptor.didKeyLength)
    throw new Error('Invalid public key size')
  return { alg: split.descriptor.name, publicKey: new Uint8Array(split.publicKey) }
}

const UNRESOLVABLE_ISSUER_BRAND = '@kokuin/token/UnresolvableIssuerError'

/**
 * The issuer could not be resolved to a usable signing key: no method, resolver, or registry entry
 * turned `iss` into one — including a resolver that has no answer, throws, or answers with something
 * unusable (an oversized document, or one not hashing to the DID asked for).
 *
 * Distinct from every other verification failure on purpose. An invalid signature or a bad `kid`
 * means the issuer *was* resolved and the token is bad (positive evidence); this means nothing was
 * learned either way, and a caller treating "could not check" as "checked and fine" fails open.
 * `@kokuin/capability`'s revocation checker turns on this distinction, so it must be a type, not a
 * message — text matching is how such a check regresses silently.
 */
export class UnresolvableIssuerError extends Error {
  /**
   * Identifies the error by value, not identity: within this package `instanceof` is exact, but a
   * duplicated `@kokuin/token` in a consumer's tree would make a cross-copy `instanceof` false (which
   * fails closed, so this is hardening). Consumers should use `isUnresolvableIssuerError`.
   */
  static get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  /** The brand, readable from an instance — what `isUnresolvableIssuerError` matches on. */
  get brand(): string {
    return UNRESOLVABLE_ISSUER_BRAND
  }

  constructor({ message, options }: UnresolvableIssuerErrorParams) {
    super(message, options)
    this.name = 'UnresolvableIssuerError'
  }
}

/**
 * Whether a thrown value means the issuer could not be resolved.
 *
 * Prefer this to `instanceof UnresolvableIssuerError` across a package boundary: it matches on the
 * brand, so it holds even if the thrower and the checker resolved different copies of this package.
 */
export function isUnresolvableIssuerError(value: unknown): value is UnresolvableIssuerError {
  return (
    value instanceof Error && (value as { brand?: unknown }).brand === UNRESOLVABLE_ISSUER_BRAND
  )
}

const ISSUER_KEY_NOT_FOUND_BRAND = '@kokuin/token/IssuerKeyNotFoundError'

/**
 * A DID method resolved the issuer, and the token then named a key that issuer does not have. The
 * counterpart of {@link UnresolvableIssuerError}: a `DIDMethodResolver` needs a way to say "resolved,
 * and the token is bad" too, else `resolveIssuerWithDoc` wraps everything a method throws as
 * unresolvable and an unauthenticated `kid` naming a real DID and an invented key reads as "could not
 * check" rather than "checked, and bad". Throw it only for that; not knowing the DID at all is
 * {@link UnresolvableIssuerError}.
 */
export class IssuerKeyNotFoundError extends Error {
  /** @see UnresolvableIssuerError.brand — same reasoning, across the same package boundary. */
  static get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  /** The brand, readable from an instance — what `isIssuerKeyNotFoundError` matches on. */
  get brand(): string {
    return ISSUER_KEY_NOT_FOUND_BRAND
  }

  constructor({ message, options }: IssuerKeyNotFoundErrorParams) {
    super(message, options)
    this.name = 'IssuerKeyNotFoundError'
  }
}

/**
 * Whether a thrown value means the issuer resolved but does not have the key the token named.
 *
 * Prefer this to `instanceof IssuerKeyNotFoundError` across a package boundary, for the same
 * reason as {@link isUnresolvableIssuerError}.
 */
export function isIssuerKeyNotFoundError(value: unknown): value is IssuerKeyNotFoundError {
  return (
    value instanceof Error && (value as { brand?: unknown }).brand === ISSUER_KEY_NOT_FOUND_BRAND
  )
}

export type ResolveIssuerHeader = { kid?: string }

export type ResolveIssuerWithDocResult = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
  /** Present when iss was a peer:4 long form or resolver returned a doc — caller may use to populate a cache. */
  peer4Doc?: { shortForm: string; doc: DIDDoc }
}

/**
 * Whether to resolve the issuer's *current* signing key or one it signed with in the past. `false`
 * (default) asks {@link DIDMethodResolver.resolve} — the safe question, right for a live signer.
 * `true` asks {@link DIDMethodResolver.resolveHistoric}, an explicit statement that the artefact was
 * issued in the past and must survive key rotation. A resolver with no `resolveHistoric` **refuses**
 * rather than falling back to `resolve`, which would be the permissive scan by another name.
 */
export type ResolveIssuerMode = { historic?: boolean }

/** Params for {@link resolveIssuer} / {@link resolveIssuerWithDoc}. */
export type ResolveIssuerParams = {
  iss: string
  algorithms?: SignatureAlgorithms
  header?: ResolveIssuerHeader
  resolver?: DIDResolver
  methods?: MethodRegistry
  /** See {@link ResolveIssuerMode.historic}. */
  historic?: boolean
}

/**
 * Resolve a token issuer (did:key or did:peer:4) and return alg + public key,
 * plus the decoded peer:4 doc when one was obtained inline or via the resolver.
 * Callers writing to a DID cache should write `peer4Doc` only after signature verification.
 *
 * The `historic` param selects which question is asked of a `DIDMethodResolver` — see
 * {@link ResolveIssuerMode}. It reaches only the method-registry branch: `did:key` carries its key
 * in the identifier and a `did:peer:4` document is fixed by its own hash, so neither has a past key
 * set distinct from its present one.
 */
export async function resolveIssuerWithDoc({
  iss,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<ResolveIssuerWithDocResult> {
  if (methods != null) {
    const methodResolver = findMethodResolver({ registry: methods, did: iss })
    if (methodResolver != null) {
      // The historic question is answered only by `resolveHistoric`; a resolver without one is not
      // asked `resolve` instead, which would substitute a different question. `UnresolvableIssuerError`
      // is right — nothing was learned either way, which a fail-closed caller treats as a denial.
      if (historic && methodResolver.resolveHistoric == null) {
        throw new UnresolvableIssuerError({
          message: `DID method ${methodResolver.method} cannot resolve historic keys: ${iss}`,
        })
      }
      // A method resolver throws its own error strings; re-type them so a method-backed resolution
      // failure is indistinguishable from the built-in ones below. Message preserved, original kept
      // as `cause`.
      let resolved: ResolvedSigningKey
      try {
        // Called as a method of its own resolver, not detached: an implementation may be a class with
        // private state.
        resolved =
          historic && methodResolver.resolveHistoric != null
            ? await methodResolver.resolveHistoric({ did: iss, header })
            : await methodResolver.resolve({ did: iss, header })
      } catch (cause) {
        // Except the one failure that is not a failure to resolve: "I have this issuer, it has no such
        // key" is what the `kid` branches below report for `did:peer:4` (ordinary errors — see
        // IssuerKeyNotFoundError). Wrapping it would let an unauthenticated header make any issuer read
        // as unresolvable, which callers fail closed on.
        if (isIssuerKeyNotFoundError(cause)) {
          throw cause
        }
        // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
        throw new UnresolvableIssuerError({
          message: cause instanceof Error ? cause.message : `Unknown DID: ${iss}`,
          options: { cause },
        })
      }
      return { alg: resolved.alg, publicKey: resolved.publicKey }
    }
  }

  if (isPeer4(iss)) {
    const shortForm = getPeer4ShortForm(iss)

    if (iss !== shortForm) {
      const { doc } = decodePeer4({ longForm: iss })
      const [alg, publicKey] = resolveKidOrAuth(doc, header.kid, algorithms)
      return { alg, publicKey, peer4Doc: { shortForm, doc } }
    }

    if (resolver == null) {
      throw new UnresolvableIssuerError({ message: `Unknown DID: ${shortForm}` })
    }
    // Throwing is the normal style for a network-backed resolver, so one that throws must be
    // indistinguishable from one that returns nothing — else the fail-closed guarantee holds only for
    // resolvers that signal failure by returning `undefined`.
    let doc: DIDDoc | undefined
    try {
      doc = await resolver(shortForm)
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    if (doc == null) {
      throw new UnresolvableIssuerError({ message: `Unknown DID: ${shortForm}` })
    }
    // An unusable answer — oversized, or not hashing to the DID asked for — counts as unresolvable,
    // not an ordinary fault: else a caller failing closed solely on `UnresolvableIssuerError` takes a
    // broken or lying resolver as "not revoked". No availability cost worth weighing — a resolver
    // willing to lie about documents already controls resolution completely.
    try {
      assertDocWithinMaxSize(doc)
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: cause instanceof Error ? cause.message : `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    // The same holds for a doc encodePeer4 refuses: one failing the document schema, or past the
    // 2048-byte base58 encode limit (below the 4 KiB size bound). No short form hashes to it.
    let expected: string
    try {
      expected = encodePeer4(doc).shortForm
    } catch (cause) {
      // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
      throw new UnresolvableIssuerError({
        message: cause instanceof Error ? cause.message : `Unknown DID: ${shortForm}`,
        options: { cause },
      })
    }
    if (expected !== shortForm) {
      throw new UnresolvableIssuerError({ message: 'DIDResolver: short form/doc hash mismatch' })
    }
    const [alg, publicKey] = resolveKidOrAuth(doc, header.kid, algorithms)
    return { alg, publicKey, peer4Doc: { shortForm, doc } }
  }

  // `iss` narrows to `never` here (isPeer4's `value is string` collapses the false case), so route
  // the prefix check through a helper taking an unnarrowed `string`.
  if (!hasKeyPrefix(iss)) {
    throw new UnresolvableIssuerError({ message: `Unknown DID: ${iss}` })
  }
  return readDIDKey({ did: iss, algorithms })
}

function hasKeyPrefix(did: string): boolean {
  return did.startsWith(PREFIX)
}

/**
 * Resolve a token issuer to [alg, publicKey]. Backward-compatible wrapper around resolveIssuerWithDoc.
 */
export async function resolveIssuer({
  iss,
  header = {},
  resolver,
  methods,
  historic = false,
  algorithms = signatureAlgorithms,
}: ResolveIssuerParams): Promise<[SignatureAlgorithmName, Uint8Array]> {
  const { alg, publicKey } = await resolveIssuerWithDoc({
    iss,
    header,
    resolver,
    methods,
    historic,
    algorithms,
  })
  return [alg, publicKey]
}

function resolveKidOrAuth(
  doc: DIDDoc,
  kid: string | undefined,
  algorithms: SignatureAlgorithms,
): [SignatureAlgorithmName, Uint8Array] {
  if (kid == null) {
    const firstAuth = doc.authentication?.[0]
    if (firstAuth == null) {
      throw new Error(
        'resolveIssuer: did:peer:4 token missing kid and doc has no authentication entries',
      )
    }
    return resolveKidFromDoc(doc, firstAuth, algorithms)
  }
  // A kid must reference a method the subject authorized for `authentication`. Without this
  // check a key listed only under `assertionMethod` (or any other relationship) could sign
  // tokens. `KidNotFound` still takes precedence so a genuinely absent kid is reported as such.
  const method = (doc.verificationMethod as Array<VerificationMethod>).find((m) => m.id === kid)
  if (method == null) {
    throw new Error(`KidNotFound: ${kid}`)
  }
  const auth = doc.authentication
  if (auth == null || !auth.includes(kid)) {
    throw new Error(`resolveIssuer: kid ${kid} is not an authentication method`)
  }
  return resolveKidFromDoc(doc, kid, algorithms)
}

function resolveKidFromDoc(
  doc: DIDDoc,
  kid: string,
  algorithms: SignatureAlgorithms,
): [SignatureAlgorithmName, Uint8Array] {
  const method = (doc.verificationMethod as Array<VerificationMethod>).find((m) => m.id === kid)
  if (method == null) {
    throw new Error(`KidNotFound: ${kid}`)
  }
  if (method.publicKeyMultibase.length > algorithms.maxEncodedKey) {
    throw new Error('Invalid verification method: key too large')
  }
  const bytes = decodeMultibase(method.publicKeyMultibase)
  const split = algorithms.splitMulticodec(bytes)
  if (split == null) {
    throw new Error('Unsupported verification method codec')
  }
  return [split.descriptor.name, new Uint8Array(split.publicKey)]
}

/**
 * Fold a DID to its canonical form for equality comparison.
 * For did:peer:4, returns the short form regardless of whether input is long or short.
 * All other DID methods pass through unchanged.
 */
export function normalizeDID(did: string): string {
  return isPeer4(did) ? getPeer4ShortForm(did) : did
}

/**
 * The X25519 public key a DID document publishes for key agreement, or `null` when it
 * publishes none.
 *
 * Unlike a `did:key` EdDSA identity — whose agreement key is *derived* from its signing key
 * via the birational map — a peer:4 identity carries an independent agreement key in its doc.
 * A sender MUST use the published key: the derived one is a different key and will not decrypt.
 */
export function getAgreementKey(doc: DIDDoc): Uint8Array | null {
  const descriptor = agreementAlgorithms.get('X25519')
  if (descriptor == null) throw new Error('Unsupported key agreement algorithm')
  const fragments = doc.keyAgreement
  if (fragments == null) {
    return null
  }
  for (const fragment of fragments) {
    const method = doc.verificationMethod.find(
      (verificationMethod: VerificationMethod) => verificationMethod.id === fragment,
    )
    if (method == null) {
      continue
    }
    // Bound before decoding — base58.decode is O(n^2) — same as resolveKidFromDoc().
    if (method.publicKeyMultibase.length > descriptor.maxEncodedKey) {
      continue
    }
    let bytes: Uint8Array
    try {
      bytes = decodeMultibase(method.publicKeyMultibase)
    } catch {
      // A legal-but-unsupported multibase prefix (e.g. base64) shouldn't abort the scan of an
      // otherwise-good keyAgreement list — skip it, consistent with a missing method above.
      continue
    }
    if (!equalBytes(descriptor.multicodec, bytes.subarray(0, descriptor.multicodec.length))) {
      continue
    }
    const publicKey = bytes.slice(descriptor.multicodec.length)
    if (publicKey.length !== descriptor.publicKeyLength) {
      // Wrong-length key: treat like any other unusable entry so the caller gets the clear
      // "no agreement key" error instead of a RangeError from noble later.
      continue
    }
    return publicKey
  }
  return null
}

export type SigningKeysOfParams = { did: string; algorithms?: SignatureAlgorithms }

/**
 * The signing keys a DID carries in its identifier, or `null` when it carries none. `did:key` is its
 * key; a `did:peer:4` long form embeds the document, so its `authentication` keys (signing is what
 * a pin or a membership is for) are readable from the string. Anything network-backed -- a
 * short-form `did:peer:4`, `did:kokuin:` -- answers `null` rather than looking up.
 *
 * Throws on an identifier that claims to carry a key and does not; the caller treats that as no
 * match.
 */
export function signingKeysOf(
  input: string | SigningKeysOfParams,
): Array<ResolvedSigningKey> | null {
  const { did, algorithms = signatureAlgorithms } =
    typeof input === 'string' ? { did: input } : input
  if (did.startsWith('did:key:')) {
    return [readDIDKey({ did, algorithms })]
  }
  if (!isPeer4(did) || did === getPeer4ShortForm(did)) {
    return null
  }
  const { doc } = decodePeer4({ longForm: did })
  const keys: Array<ResolvedSigningKey> = []
  for (const id of doc.authentication ?? []) {
    const method = doc.verificationMethod.find((entry) => entry.id === id)
    if (method == null || method.publicKeyMultibase.length > algorithms.maxEncodedKey) {
      continue
    }
    let info: [ResolvedSigningKey['alg'], Uint8Array] | null = null
    try {
      const split = algorithms.splitMulticodec(decodeMultibase(method.publicKeyMultibase))
      info = split == null ? null : [split.descriptor.name, new Uint8Array(split.publicKey)]
    } catch {
      // Legal-but-unsupported multibase, or another key kind: not the pin either way, and one
      // unreadable entry must not hide a readable one below.
      continue
    }
    if (info != null) {
      keys.push({ alg: info[0], publicKey: info[1] })
    }
  }
  return keys
}
