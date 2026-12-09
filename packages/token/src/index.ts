export type { DIDCacheSetParams } from './cache.js'
export {
  type CreateInMemoryDIDCacheOptions,
  createInMemoryDIDCache,
  type DIDCache,
  type DIDResolver,
} from './cache.js'
export type {
  AgreementKey,
  GetDIDForKeyParams,
  GetDIDParams,
  IssuerKeyNotFoundErrorParams,
  ReadDIDKeyParams,
  ResolveIssuerParams,
  SigningKeysOfParams,
  UnresolvableIssuerErrorParams,
} from './did.js'
export {
  CODECS,
  DIDDocumentMissingError,
  getAgreementKey,
  getAlgorithmAndPublicKey,
  getDID,
  getDIDForKey,
  getSignatureInfo,
  IssuerKeyNotFoundError,
  isDIDDocumentMissingError,
  isIssuerKeyNotFoundError,
  isUnresolvableIssuerError,
  normalizeDID,
  type ResolveIssuerHeader,
  type ResolveIssuerMode,
  type ResolveIssuerWithDocResult,
  readDIDKey,
  resolveIssuer,
  resolveIssuerWithDoc,
  signingKeysOf,
  UnresolvableIssuerError,
} from './did.js'
export type {
  CreateFullIdentityParams,
  CreateKeyAgreementIdentityForDIDParams,
  CreateSigningIdentityForDIDParams,
  CreateSigningIdentityParams,
  DecapsulateParams,
  KEMIdentity,
  KeyAgreementIdentityAgreeKeyParams,
  MultiKeyIdentityAgreeKeyParams,
  MultiKeyIdentitySignTokenParams,
  SigningIdentitySignTokenParams,
} from './identity.js'
export {
  type CreateIdentityInput,
  type CryptoOptions,
  createFullIdentity,
  createIdentity,
  createKeyAgreementIdentity,
  createKeyAgreementIdentityForDID,
  createSigningIdentity,
  createSigningIdentityForDID,
  type FullIdentity,
  type Identity,
  type IdentityKeySpec,
  type IdentityProvider,
  isFullIdentity,
  isKEMIdentity,
  isKeyAgreementIdentity,
  isOwnIdentity,
  isSigningIdentity,
  type KeyAgreementIdentity,
  type KeyAlg,
  type KeyPurpose,
  type MultiKeyIdentity,
  type OwnIdentity,
  type ResolvedKey,
  randomIdentity,
  type SigningIdentity,
  type SignTokenOptions,
  type YieldOptions,
} from './identity.js'
export type { KeyEntry, KeyStore, MutableKeyEntry } from './keystore.js'
export type {
  DIDMethodResolverResolveHistoricParams,
  DIDMethodResolverResolveMemberHistoricParams,
  DIDMethodResolverResolveMemberParams,
  DIDMethodResolverResolveParams,
  FindMethodResolverParams,
} from './method.js'
export {
  type AgreementAlgorithm,
  type DIDMethodResolver,
  findMethodResolver,
  type MemberQuery,
  type MethodRegistry,
  type ResolvedAgreementKey,
  type ResolvedHistoricMember,
  type ResolvedMember,
  type ResolvedSigningKey,
} from './method.js'
export type { VerifyMultihashParams } from './multibase.js'
export {
  decodeMultibase,
  encodeMultibase,
  multihashSHA256,
  verifyMultihash,
} from './multibase.js'
export type { DecodePeer4Params } from './peer4.js'
export {
  type DecodePeer4Options,
  type DIDDoc,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isPeer4,
  type VerificationMethod,
  validateDIDDoc,
  validatePeer4LongForm,
} from './peer4.js'
export { createPeer4DocumentMethod, type Peer4DocumentLoader } from './peer4-documents.js'
export { MEMBER_PIN_ALGORITHMS } from './policy.js'
export {
  type CreateSignedHeaderValidatorParams,
  capabilitySchema,
  createSignedHeaderValidator,
  type SignatureAlgorithm,
  type SignedHeader,
  type SignedPayload,
  type SupportedHeader,
  signedHeaderSchema,
  signedPayloadSchema,
  supportedHeaderSchema,
  type UnsignedHeader,
  unsignedHeaderSchema,
  validateAlgorithm,
  validateSignedHeader,
  validateSignedPayload,
  validateUnsignedHeader,
} from './schemas.js'
export {
  decodePrivateKey,
  encodePrivateKey,
  randomPrivateKey,
} from './signer.js'
export type { AssertTimeClaimsValidParams } from './time.js'
export {
  assertTimeClaimsValid,
  now,
  type TimeClaimsPayload,
  type TimeValidationOptions,
} from './time.js'
export type {
  CreateTokenGuardsParams,
  CreateUnsignedTokenParams,
  SignTokenParams,
  TokenGuards,
  VerifyTokenParams,
} from './token.js'
export {
  createTokenGuards,
  createUnsignedToken,
  isSignedToken,
  isUnsignedToken,
  isVerifiedToken,
  signToken,
  type VerifySignedPayloadInput,
  type VerifyTokenOptions,
  verifySignedPayload,
  verifyToken,
} from './token.js'
export type * from './types.js'
export { decodeSignedToken, stringifyToken } from './utils.js'
export type { GetVerifierParams, VerifierParams } from './verifier.js'
export {
  getVerifier,
  type Verifier,
  type Verifiers,
} from './verifier.js'
