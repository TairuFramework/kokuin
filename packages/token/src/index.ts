export type { DIDCacheGet, DIDCacheSet, DIDCacheSetParams } from './cache.js'
export {
  type CreateInMemoryDIDCacheOptions,
  createInMemoryDIDCache,
  type DIDCache,
  type DIDResolver,
} from './cache.js'
export { type DocumentDeniedParams, documentDenied } from './denial.js'
export type {
  AgreementKey,
  GetDIDForKeyParams,
  GetDIDParams,
  IssuerKeyNotFoundErrorParams,
  KeyRelationshipErrorParams,
  ReadDIDKeyParams,
  ResolveIssuerParams,
  ResolveKidOrAuthParams,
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
  KeyRelationshipError,
  normalizeDID,
  type ResolveIssuerHeader,
  type ResolveIssuerMode,
  type ResolveIssuerWithDocResult,
  readDIDKey,
  resolveIssuer,
  resolveIssuerWithDoc,
  resolveKidOrAuth,
  signingKeysOf,
  UnresolvableIssuerError,
} from './did.js'
export {
  assertControllerDID,
  assertDeviceDID,
  assertKeyDID,
  CONTROLLER_DID_PREFIX,
  type ControllerDID,
  type DeviceDID,
  isControllerDID,
  isKeyDID,
  isPeerDID,
  isShortDeviceDID,
  type KeyDID,
} from './identifiers.js'
export type {
  CreateFullIdentityParams,
  CreateSigningIdentityForDIDParams,
  CreateSigningIdentityParams,
  DecapsulateParams,
  KEMIdentity,
  KEMKeyNotHeldErrorParams,
  MultiKeyIdentitySignTokenParams,
  SigningIdentitySignTokenParams,
} from './identity.js'
export {
  type CreateDeviceIdentityParams,
  type CreateIdentityInput,
  type CryptoOptions,
  createDeviceIdentity,
  createFullIdentity,
  createIdentity,
  createSigningIdentity,
  createSigningIdentityForDID,
  type FullIdentity,
  type Identity,
  type IdentityKeySpec,
  type IdentityProvider,
  isFullIdentity,
  isKEMIdentity,
  isOwnIdentity,
  isSigningIdentity,
  KEMKeyNotHeldError,
  type KeyAlg,
  type KeyPurpose,
  type KeySigningIdentity,
  type MultiKeyIdentity,
  type OwnIdentity,
  type ResolvedKey,
  randomIdentity,
  type SignerKey,
  type SigningIdentity,
  type SignTokenOptions,
  type YieldOptions,
} from './identity.js'
export type { SigningKeyPurpose } from './key-purpose.js'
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
  type DeviceKeys,
  type DIDDoc,
  decodePeer4,
  encodePeer4,
  getPeer4ShortForm,
  isDeviceDID,
  MalformedDocumentError,
  type MalformedDocumentReason,
  type Relationship,
  type VerificationMethod,
  validateDeviceDocument,
  validateDIDDoc,
  validatePeer4LongForm,
} from './peer4.js'
export { createPeer4DocumentMethod, type Peer4DocumentLoader } from './peer4-documents.js'
export { MAX_PEER4_LONG_FORM_LENGTH } from './peer4-limits.js'
export {
  DEVICE_AGREEMENT_ALGORITHM,
  DEVICE_AUTHORITY_ALGORITHM,
  DEVICE_WRITE_ALGORITHM,
  DID_SIGNING_ALGORITHMS,
  MEMBER_PIN_ALGORITHMS,
} from './policy.js'
export { type EncodePublicKeyParams, encodePublicKey } from './public-key.js'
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
