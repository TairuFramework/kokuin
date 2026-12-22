import { describe, expect, expectTypeOf, test } from 'vitest'

import * as controller from '../src/index.js'

describe('public surface', () => {
  test('exports everything downstream repos need', () => {
    for (const name of [
      'VERSION_TAG',
      'canonicalBytes',
      'digestOf',
      'digestControllerLog',
      'verifyDigest',
      'MAX_CANONICAL_DEPTH',
      'withinCanonicalDepth',
      'isCanonicalizable',
      'authorityPath',
      'agreementPath',
      'recoveryPath',
      'deriveKeyMaterial',
      'deriveKeyPair',
      'createInception',
      'createRotate',
      'createReset',
      'keyTarget',
      'isKeyTarget',
      'KEY_TARGET_PREFIX',
      'didFromInception',
      'decodeKey',
      'tryDecodeKey',
      'verifyInception',
      'verifyRotate',
      'verifyReset',
      'verifySignatures',
      'foldLog',
      'keyStateAt',
      'snapshotOf',
      'isMemberEntry',
      'ROTATE_NEEDS_SNAPSHOT',
      'SNAPSHOT_MALFORMED',
      'SNAPSHOT_MEMBER_KEY_IS_ROOT',
      'SNAPSHOT_MEMBER_DID_MISMATCH',
      'SNAPSHOT_MEMBER_DOCUMENT_MISSING',
      'SNAPSHOT_MEMBER_DOCUMENT_REPEATED',
      'SNAPSHOT_DROPS_RETIRED_KEY',
      'createAdd',
      'createRenew',
      'createRemove',
      'createRevoke',
      'isEpochEventShape',
      'verifyEpochSignature',
      'MAX_EPOCH_EVENTS',
      'MAX_LOG_EVENTS',
      'MAX_EVENT_PARENTS',
      'MAX_EVENT_BYTES',
      'MAX_EVENT_SIGNATURES',
      'MAX_FAILED_SIGNATURES',
      'TOO_MANY_FAILED_SIGNATURES',
      'DEFAULT_LEASE_SECONDS',
      'resolveBranches',
      'authoritativeLog',
      'createMemoryLogStore',
      'mergeLogs',
      'pruneLog',
      'epochHeads',
      'LOG_FORKED',
      'LOG_NOT_AUTHORITATIVE',
      'LOG_UNFOLDABLE',
      'enumerateProfiles',
      'handleForDID',
      'createControllerResolver',
      'EPOCH_SATURATED',
      'MEMBER_NOT_EFFECTIVE',
      'createControllerIdentity',
    ]) {
      expect(controller).toHaveProperty(name)
    }
  })

  test('exports the types authoritativeLog is written in', () => {
    expectTypeOf(controller.authoritativeLog)
      .parameter(0)
      .toEqualTypeOf<controller.AuthoritativeLogParams>()
    expectTypeOf(controller.authoritativeLog).returns.toEqualTypeOf<
      Promise<controller.AuthoritativeLog>
    >()
  })

  test('does not leak internal helpers', () => {
    expect(controller).not.toHaveProperty('signEvent')
    expect(controller).not.toHaveProperty('createControllerResolverWithin')
  })

  test('does not export the capability-authorised revoke surface', () => {
    for (const name of [
      'foldLogAsync',
      'resolveBranchesAsync',
      'createControllerIdentityAsync',
      'createControllerIdentityWithKeyAsync',
      'createRevokeWithKey',
      'verifyEventSignedBy',
      'verifyRevoke',
      'pruneDenySet',
      'CAPABILITY_VERIFIER_FAILED',
      'CAPABILITY_VERIFIER_MALFORMED_ANSWER',
      'REVOKE_NOT_SIGNED_BY_AUDIENCE',
      'CAPABILITY_REVOKE_NEEDS_ASYNC_FOLD',
      'CAPABILITY_REVOKE_NEEDS_VERIFIER',
    ]) {
      expect(controller).not.toHaveProperty(name)
    }
  })
})
