export type {
  IsCanonicalizableParams,
  VerifyDigestParams,
  WithinCanonicalDepthParams,
} from './canonical.js'
export {
  canonicalBytes,
  digestOf,
  isCanonicalizable,
  MAX_CANONICAL_DEPTH,
  verifyDigest,
  withinCanonicalDepth,
} from './canonical.js'
export type {
  AgreementPathParams,
  AgreementSeedSource,
  AuthorityPathParams,
  DeriveKeyMaterialParams,
  DeriveKeyPairParams,
} from './derivation.js'
export {
  agreementPath,
  assertAgreementIndexes,
  authorityPath,
  deriveKeyMaterial,
  deriveKeyPair,
  recoveryPath,
} from './derivation.js'
export { TOO_MANY_FAILED_SIGNATURES } from './epoch.js'
export type { EpochSignatureSigner, VerifyEpochSignatureParams } from './epoch-events.js'
export {
  type AddEvent,
  type CreateAddParams,
  type CreateRemoveParams,
  type CreateRenewParams,
  type CreateRevokeParams,
  createAdd,
  createRemove,
  createRenew,
  createRevoke,
  type EpochEvent,
  type EpochEventCommon,
  type EpochEventType,
  type EpochSigner,
  isEpochEventShape,
  type RemoveEvent,
  type RenewEvent,
  type RevokeEvent,
  verifyEpochSignature,
} from './epoch-events.js'
export { ControllerErrors } from './error-registry.js'
export type {
  CreateInceptionParams,
  CreateResetParams,
  DidForParams,
  SigningKey,
  VerifyInceptionParams,
  VerifyResetParams,
  VerifyRotateParams,
  VerifySignaturesParams,
} from './events.js'
export {
  type CreateRotateParams,
  createInception,
  createReset,
  createRotate,
  didFor,
  didFromInception,
  type EventCommon,
  type EventType,
  type InceptionEvent,
  isKeyTarget,
  isMemberEntry,
  KEY_TARGET_PREFIX,
  keyTarget,
  type MemberEntry,
  type RotateEvent,
  type SignedEvent,
  type StateSnapshot,
  verifyInception,
  verifyReset,
  verifyRotate,
  verifySignatures,
} from './events.js'
export type { AgreementRecord, FoldLogParams, KeyStateAtParams, SnapshotOfParams } from './fold.js'
export {
  type FoldResult,
  foldLog,
  type KeyState,
  keyStateAt,
  MAX_SKIPPED_SLACK,
  type MemberState,
  RESET_HAS_TOMBSTONES,
  ROTATE_NEEDS_SNAPSHOT,
  SNAPSHOT_DROPS_RETIRED_KEY,
  SNAPSHOT_MALFORMED,
  SNAPSHOT_MEMBER_DID_MISMATCH,
  SNAPSHOT_MEMBER_DOCUMENT_MISSING,
  SNAPSHOT_MEMBER_DOCUMENT_REPEATED,
  SNAPSHOT_MEMBER_KEY_IS_ROOT,
  snapshotOf,
  TOO_MANY_UNKNOWN_EVENTS,
} from './fold.js'
export { isDetachedFoldReason } from './fold-error.js'
export { type ControllerFoldOptions, ControllerFoldScope } from './fold-scope.js'
export type { LogStoreMergeParams } from './history.js'
export {
  type AuthoritativeLog,
  type AuthoritativeLogParams,
  authoritativeLog,
  createMemoryLogStore,
  LOG_FORKED,
  LOG_NOT_AUTHORITATIVE,
  type LogStore,
} from './history.js'
export type {
  ControllerIdentity,
  CreateControllerIdentityParams,
  CreateControllerIdentityWithKeyParams,
  WithControllerIdentityParams,
} from './identity.js'
export {
  createControllerIdentity,
  createControllerIdentityWithKey,
  withControllerIdentity,
} from './identity.js'
export type { TryDecodeKeyInParams } from './keys.js'
export {
  decodeKey,
  type KeyAlgorithm,
  type TaggedKey,
  tryDecodeKey,
  tryDecodeKeyIn,
} from './keys.js'
export {
  type ProvideControllerIdentityParams,
  provideControllerIdentity,
} from './keystore-identity.js'
export {
  DEFAULT_LEASE_SECONDS,
  MAX_EPOCH_EVENTS,
  MAX_EVENT_BYTES,
  MAX_EVENT_PARENTS,
  MAX_EVENT_SIGNATURES,
  MAX_FAILED_SIGNATURES,
  MAX_LOG_EVENTS,
  NO_END_LEASE_SECONDS,
} from './limits.js'
export type { EpochHeadsParams, MergeLogsParams, PruneLogParams } from './log.js'
export {
  type ControllerLog,
  type DigestedControllerLog,
  digestControllerLog,
  epochHeads,
  isControllerLog,
  LOG_TOO_LARGE,
  LOG_UNFOLDABLE,
  MALFORMED_LOG,
  mergeLogs,
  pruneLog,
} from './log.js'
export type { MemberDocument } from './member-documents.js'
export {
  CONTROLLER_AGREEMENT_ALGORITHMS,
  CONTROLLER_SIGNING_ALGORITHMS,
  MEMBER_PIN_ALGORITHMS,
} from './policy.js'
export type { EnumerateProfilesParams } from './profiles.js'
export { enumerateProfiles, handleForDID, type ProfileEntry } from './profiles.js'
export {
  type ControllerResolver,
  type ControllerResolverOptions,
  type ControllerResolverWithMembers,
  createControllerResolver,
} from './resolver.js'
export type {
  ControllerMethodResolver,
  EffectiveMember,
  ListMembersParams,
} from './state-resolver.js'
export { EPOCH_SATURATED, MEMBER_NOT_EFFECTIVE, MEMBER_NOT_HISTORIC } from './state-resolver.js'
export type { SubjectRevokeIndexParams, SubjectRevokeIndicesParams } from './subject-revoke.js'
export {
  type CreateSubjectRevokeParams,
  createSubjectRevoke,
  subjectRevokeIndex,
  subjectRevokeIndices,
} from './subject-revoke.js'
export type { ResolveBranchesParams } from './supersede.js'
export {
  type Duplicity,
  type ResolveFailure,
  type ResolveResult,
  resolveBranches,
} from './supersede.js'
export { VERSION_TAG } from './version.js'
