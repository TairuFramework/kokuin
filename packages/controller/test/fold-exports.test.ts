import { expect, test } from 'vitest'

import * as epoch from '../src/epoch.js'
import * as fold from '../src/fold.js'
import * as epochEngine from '../src/fold-epoch.js'
import * as logEngine from '../src/fold-log.js'
import * as memberEngine from '../src/fold-members.js'
import * as scope from '../src/fold-scope.js'
import * as controller from '../src/index.js'
import * as log from '../src/log.js'
import * as members from '../src/members.js'

test.each([
  { module: epoch, name: 'epochFolding' },
  { module: fold, name: 'logFolding' },
  { module: members, name: 'memberMatching' },
  { module: members, name: 'namesRoot' },
])('fold modules keep $name private', ({ module, name }) => {
  expect(module).not.toHaveProperty(name)
})

test('fold internal helpers stay private across public modules and the package entry', () => {
  const publicNames = new Set([
    ...Object.keys(epoch),
    ...Object.keys(fold),
    ...Object.keys(members),
    ...Object.keys(scope),
  ])
  const internalNames = new Set(
    [epochEngine, logEngine, memberEngine].flatMap((module) => Object.keys(module)),
  )
  for (const name of internalNames) {
    if (publicNames.has(name)) continue
    for (const module of [epoch, fold, members, scope, log, controller]) {
      expect(module).not.toHaveProperty(name)
    }
  }
  for (const module of [epoch, fold, members, scope, log, controller]) {
    expect(Object.keys(module).filter((name) => name.includes('WithTarget'))).toEqual([])
  }
})

test.each([
  {
    module: epoch,
    name: 'epoch',
    names: [
      'ADD_DID_MISMATCH',
      'ADD_KEY_ALREADY_MEMBER',
      'ADD_KEY_DENIED',
      'ADD_KEY_IS_ROOT',
      'ADD_NOT_ROOT',
      'DEFAULT_EPOCH_LIMITS',
      'MEMBER_REVOKES_MEMBER',
      'REVOKE_NAMES_ROOT_KEY',
      'SELF_REMOVE',
      'SELF_RENEW',
      'TOO_MANY_FAILED_SIGNATURES',
      'UNKNOWN_MEMBER',
      'foldEpoch',
      'foldEpochDetailed',
    ],
  },
  {
    module: fold,
    name: 'fold',
    names: [
      'INTERNAL_FOLD_INVARIANT',
      'MAX_SKIPPED_SLACK',
      'RESET_HAS_TOMBSTONES',
      'ROTATE_NEEDS_SNAPSHOT',
      'SNAPSHOT_DROPS_RETIRED_KEY',
      'SNAPSHOT_MALFORMED',
      'SNAPSHOT_MEMBER_DID_MISMATCH',
      'SNAPSHOT_MEMBER_DOCUMENT_MISSING',
      'SNAPSHOT_MEMBER_DOCUMENT_REPEATED',
      'SNAPSHOT_MEMBER_KEY_IS_ROOT',
      'TOO_MANY_UNKNOWN_EVENTS',
      'foldLog',
      'keyStateAt',
      'snapshotOf',
    ],
  },
  {
    module: members,
    name: 'members',
    names: [
      'ROTATE_NEEDS_SNAPSHOT',
      'SNAPSHOT_DROPS_RETIRED_KEY',
      'SNAPSHOT_MALFORMED',
      'SNAPSHOT_MEMBER_DID_MISMATCH',
      'SNAPSHOT_MEMBER_DOCUMENT_MISSING',
      'SNAPSHOT_MEMBER_DOCUMENT_REPEATED',
      'SNAPSHOT_MEMBER_KEY_IS_ROOT',
      'createDenialMatcher',
      'createKeyTarget',
      'denialTargetsMember',
      'isRootKey',
      'memberCarriesKey',
      'validateSnapshot',
    ],
  },
  {
    module: scope,
    name: 'fold-scope',
    names: ['ControllerFoldScope'],
  },
  {
    module: log,
    name: 'log',
    names: [
      'LOG_FORKED',
      'LOG_NOT_AUTHORITATIVE',
      'LOG_TOO_LARGE',
      'LOG_UNFOLDABLE',
      'MALFORMED_LOG',
      'appliedCopies',
      'digestControllerLog',
      'epochHeads',
      'foldHeld',
      'isControllerLog',
      'isDigestedControllerLog',
      'mergeLogs',
      'pruneLog',
      'retainChainHistory',
      'withEpoch',
    ],
  },
  {
    module: controller,
    name: 'index',
    names: [
      'CONTROLLER_AGREEMENT_ALGORITHMS',
      'CONTROLLER_SIGNING_ALGORITHMS',
      'ControllerErrors',
      'ControllerFoldScope',
      'DEFAULT_LEASE_SECONDS',
      'EPOCH_SATURATED',
      'KEY_TARGET_PREFIX',
      'LOG_FORKED',
      'LOG_NOT_AUTHORITATIVE',
      'LOG_TOO_LARGE',
      'LOG_UNFOLDABLE',
      'MALFORMED_LOG',
      'MAX_CANONICAL_DEPTH',
      'MAX_EPOCH_EVENTS',
      'MAX_EVENT_BYTES',
      'MAX_EVENT_PARENTS',
      'MAX_EVENT_SIGNATURES',
      'MAX_FAILED_SIGNATURES',
      'MAX_LOG_EVENTS',
      'MAX_SKIPPED_SLACK',
      'MEMBER_NOT_EFFECTIVE',
      'MEMBER_NOT_HISTORIC',
      'MEMBER_PIN_ALGORITHMS',
      'NO_END_LEASE_SECONDS',
      'RESET_HAS_TOMBSTONES',
      'ROTATE_NEEDS_SNAPSHOT',
      'SNAPSHOT_DROPS_RETIRED_KEY',
      'SNAPSHOT_MALFORMED',
      'SNAPSHOT_MEMBER_DID_MISMATCH',
      'SNAPSHOT_MEMBER_DOCUMENT_MISSING',
      'SNAPSHOT_MEMBER_DOCUMENT_REPEATED',
      'SNAPSHOT_MEMBER_KEY_IS_ROOT',
      'TOO_MANY_FAILED_SIGNATURES',
      'TOO_MANY_UNKNOWN_EVENTS',
      'VERSION_TAG',
      'agreementPath',
      'assertAgreementIndexes',
      'authoritativeLog',
      'authorityPath',
      'canonicalBytes',
      'createAdd',
      'createControllerIdentity',
      'createControllerIdentityWithKey',
      'createControllerResolver',
      'createInception',
      'createMemoryLogStore',
      'createRemove',
      'createRenew',
      'createReset',
      'createRevoke',
      'createRotate',
      'createSubjectRevoke',
      'decodeKey',
      'deriveKeyMaterial',
      'deriveKeyPair',
      'didFor',
      'didFromInception',
      'digestControllerLog',
      'digestOf',
      'enumerateProfiles',
      'epochHeads',
      'foldLog',
      'handleForDID',
      'isCanonicalizable',
      'isControllerLog',
      'isDetachedFoldReason',
      'isEpochEventShape',
      'isKeyTarget',
      'isMemberEntry',
      'keyStateAt',
      'keyTarget',
      'mergeLogs',
      'provideControllerIdentity',
      'pruneLog',
      'recoveryPath',
      'resolveBranches',
      'snapshotOf',
      'subjectRevokeIndex',
      'subjectRevokeIndices',
      'tryDecodeKey',
      'tryDecodeKeyIn',
      'verifyDigest',
      'verifyEpochSignature',
      'verifyInception',
      'verifyReset',
      'verifyRotate',
      'verifySignatures',
      'withControllerIdentity',
      'withinCanonicalDepth',
    ],
  },
])('$name keeps its existing runtime exports', ({ module, names }) => {
  expect(Object.keys(module).sort()).toEqual(names)
})
