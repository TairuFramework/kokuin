# @kokuin/controller

## 0.9.11

### Patch Changes

- Add `withControllerIdentity` for a single operation and clear temporary private keys after controller derivation, signing, and decapsulation, including when a provider fails. Multi-key token identities also clear temporary decapsulation keys. Crypto providers must not keep or cache the private keys they receive or the `secretKey` they return. A controller identity remains usable after its caller clears the `Buffer` that it was made from. Refused derivation input, mismatched keys, ended identities, malformed epoch events and wrong signature counts now throw `ControllerErrors` with their own reasons.

- Export `NO_END_LEASE_SECONDS` for member leases that expire at 9999-12-31T23:59:59Z. Use it as the lease itself, do not add it to the current time.

## 0.9.10

### Patch Changes

- `createSubjectRevoke` takes the log's `events`, which are now required, and keeps the members, leases, removals and denials that they made. Before, the new rotate kept only what the chain itself stated.

## 0.9.9

### Patch Changes

- Read the time of the device flow from the runtime, and derive the identity keys in parallel.

## 0.9.8

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

## 0.9.7

### Patch Changes

- Carry each member document once per controller generation. Later snapshots must use the short DID. Rotations with members or removed members now require the folded prior state.

## 0.9.6

### Patch Changes

- Require write or authority key purposes, reject classical controller signatures and expose algorithm classes and DID helpers. Rename peer, multi-key, revocation, lifetime and owner APIs and update composite seed derivation across all providers together. Replace removed controller exports `encodeKey`, `EncodeKeyParams` and `DID_PREFIX` with `encodePublicKey`, `EncodePublicKeyParams` and `CONTROLLER_DID_PREFIX` from `@kokuin/token`.

## 0.9.5

### Patch Changes

- Apply member denials document-wide when any key in a member's validated document or its DID is denied. Separate leaf and authority keys in member resolution, require the composite authority key to sign member epoch events (ren/rmv/rev), and refuse Ed25519 member signatures. Raise MAX_EVENT_BYTES from 8,192 to 9,503.

## 0.9.4

### Patch Changes

- Use @sozai/cache for the canonical digest cache.

## 0.9.3

### Patch Changes

- Use @sozai/cache for bounded LRU caches.

## 0.9.2

### Patch Changes

- controller digests reuse a bounded cache of recently hashed canonical bodies.

## 0.9.1

### Patch Changes

- Hash each distinct controller key target once per fold in TypeScript and Rust.
  Expose an explicit operation scope for reusing verified folds over complete signed inputs and their crypto provider.
  Keep resolver memoisation unchanged for callers without an operation scope.

  Share the fold-local target map with retained member denials and epoch checks in both languages.

- Controllers publish composite ML-DSA-65 and Ed25519 signing keys only, one key per event. Logs with Ed25519 controller keys are refused, and the same seed gives a new controller DID. Device and member keys stay Ed25519.

  Key names and key denials are now the digest of the encoded key. `keyFromTarget` is removed: use `keyTarget` and `isKeyTarget`. A rotation that denies a key its own state still commits to is refused. A controller-signed token without a `kid` is refused.

  `createRotate` refuses a prior event, seed or profile that does not match the log.

- Refuse unknown fields in controller logs, signed events and rotation snapshot members at log admission. Align TypeScript and Rust malformed-log failures before copying or digesting stored values, including trusted epoch evidence and legacy stored chains. Preserve valid wire values and their digests.

## 0.9.0

### Minor Changes

- Remove classical key agreement descriptors, identities, derivation and JWE encryption. Use X-Wing KEM identities and HPKE JWE encryption; signing identities no longer provide agreement.

  Keep FullIdentity and createFullIdentity as signing-only APIs, including their parameter type and type guard.

  Use X-Wing agreement seeds and KEM identities across Ledger, keystores, vault factors, stored vault coordinators and controller conformance checks.

  Reject unavailable DID KEM keys with typed vault errors and reject malformed encapsulations as tampering.

  Expose Noble X-Wing key derivation, encapsulation and decapsulation on both native and Node backends.

  Export controller-derived X-Wing agreement seeds from the deterministic HD keystore with Ledger-compatible validation and a shared AgreementSeedSource capability. Remove the controller test dependency on deterministic to keep the package graph acyclic.

  Refuse deterministic keystore access to controller derivation ancestors and authority, agreement and recovery subtrees through key entries and signing identities, including numeric keyIDs 0 and 1 and custom base paths. Share agreement index validation with the Ledger provider.

  Resolve long-form peer4 recipients from their embedded document before registered methods, preserving registry precedence for did:key and short-form peer4 recipients.

  Validate canonical peer4 long forms and resolve short forms through stored documents with explicit missing-document errors.

  Support peer4 documents up to the 4 KB document limit with bounded base58btc encoding and decoding in TypeScript and Rust.

  Accelerate base58btc conversion with large radix chunks in TypeScript and Rust, preserving existing encodings and limits.

  Export the maximum peer4 long-form DID length derived from the default document size and share its encoded document calculation with the decoder.

  Sign peer4 record operations with short-form issuers and preserve missing-document errors while memoising successful verification.

  Add an optional transactional copy persistence participant for stored and removed vault record copies, including replacement and pruning.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.9.0

## 0.7.4

### Patch Changes

- Centralise signature and agreement algorithm descriptors and make controller, record-op and management-member algorithm policies explicit. Controller event signing batches each key under its own algorithm while preserving signature order.

  Two TypeScript type breaks accompany this change: SigningIdentity now requires alg, and algorithm value fields (including VerifyItem.alg and ResolvedSigningKey.alg) and Verifiers keys widen to SignatureAlgorithmName (string). The controller types KeyAlgorithm and TaggedKey.alg also widen to string. The shipped SignatureAlgorithm union remains available. Implementers of SigningIdentity and consumers that assumed a closed algorithm union must update their types.

  The new optional algorithms registry options on token verification, issuer resolution, did:key helpers and controller key decoding and signature verification allow isolated registries. No new algorithm is enabled, and no accepted or refused input changes under the shipped policies. Existing errors and wire representations are preserved.

## 0.7.3

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.2

### Patch Changes

- Let `loadLog` return a `DigestedControllerLog` (built with `digestControllerLog`) so the fold memo keys on the caller's digest of the log and answers a repeat resolution without hashing or copying it.

  Code that wraps `loadLog` and reads its result must now handle the digested form, and should pass the pair through unchanged so the digest keeps matching the log.

## 0.7.1

### Patch Changes

- Restore runtime-neutral controller folding and identity construction without structuredClone while preserving deep snapshot isolation.

## 0.7.0

### Minor Changes

- Await controller signing, verification, folding, branch resolution, history, log helpers and identity construction. Pass crypto through top-level params fields or builder parameters. Default reverification uses strict signatures.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  `deviceRevokeIndices` names its root-chain field `chain`, matching `deviceRevokeIndex`.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/token@0.7.0

## 0.2.4

### Patch Changes

- Root snapshots carry removed incarnations as tombstones in a new `u` field beside `m`/`d` (a previous verifier ignores it and sees them as absent); `snapshotOf` keeps removed members unless dropped. A reset must not carry `u` (`RESET_HAS_TOMBSTONES`). New `resolveMemberHistoric(did, { did, add, gen })`: resolves an incarnation that was effective in the current generation, including after removal and a later deny of a removed member; refuses another generation, an unknown incarnation and a denied live member (`MEMBER_NOT_HISTORIC`). Controller resolvers return each deny entry raw plus its canonical form, so a `did:peer:4` denied in long form is also denied in short form. `resolveMemberHistoric` now always returns a `removed` flag that is false only when the incarnation is present and effective in the head, and true for every other resolving answer, including pruned entries.

  `KeyState.members` keeps its 0.2 behaviour: chain states hold only live snapshot members, and the head also holds epoch removals. Snapshot tombstones live separately in the new `KeyState.tombstones?: ReadonlyMap<string, MemberEntry>`, keyed by add digest. The head carries the last chain state's tombstones.

  The epoch fold also keeps its 0.2 behaviour: snapshot tombstones never enter causal membership. Root renewal/removal of a tombstoned add refuses because the target is not a member. Tombstoned signers refuse because they are not members. A live member may revoke a tombstoned incarnation's DID without invalidating its historic evidence. The fold always supplies `tombstones`. Readers treat an omitted map on caller-built states as empty. `createReset` silently drops `snapshot.removed`, allowing a reset built from `snapshotOf(head)` after removal. The reset never carries `u`, and the fold retains `RESET_HAS_TOMBSTONES`.

  Logs written by this version fold on 0.2.3 to the same members, deny sets and epoch effects: 0.2.3 ignores `u`. Only inputs that kokuin's builders never emit from honest state are newly refused: a reset carrying `u` (`RESET_HAS_TOMBSTONES`), a reset whose `g` is not a safe integer, and a malformed `u` (an add duplicated across `m` and `u` or within `u`, a non-array, a negative lease, a non-EdDSA or root-key pin, or a DID that does not carry its pin).

## 0.2.3

### Patch Changes

- Add `deviceRevokeIndices({ did, chain, subject })`: every same-generation rotate that newly denies the subject, folded once. A verifier checking a specific rotate, or applying its own generation floor, uses it instead of the first index, so a re-revoke after a reset is found.

## 0.2.2

### Patch Changes

- Export `deviceRevokeIndex` to find the first same-generation rotate newly denying a subject. Resets never count, and deny entries and the subject use canonical DID comparison, including equivalent `did:peer:4` long and short forms. Export `createDeviceRevoke` and `CreateDeviceRevokeParams` to build a rotate preserving the folded snapshot and adding one denial. An already-denied subject or invalid chain throws. Both helpers require a root-chain `icp` at index zero and only `rot` events afterwards.

## 0.2.0

### Minor Changes

- Management tier on the controller log (breaking). Management authority now lives in the log: root adds Ed25519 management members (`createAdd`), which renew and remove each other and revoke edge holders without the root (`createRenew`, `createRemove`, `createRevoke`), as epoch events that merge by union rather than fork the log.

  Breaking:

  - The capability-authorised revoke is removed: `createRevokeWithKey`, `foldLogAsync`, `resolveBranchesAsync`, `createControllerIdentityAsync` / `createControllerIdentityWithKeyAsync`, `FoldOptions.verifyCapability`, `verifyRevoke` and the `unverified` / `needs-capability-verification` results are gone. `createRevoke` is now the epoch revoke builder, with new parameters.
  - `rev` leaves the root chain, which now holds only `icp` and `rot`. Every rotate is a settlement carrying a full state snapshot (`m` members, `d` denials): `createRotate` takes `snapshot` (required, build it with `snapshotOf`, which replaces `pruneDenySet`) and `seal` directly in its params — the `options` object and `CreateRotateOptions` are gone. `createReset` takes an optional snapshot.
  - **Existing logs:** every log containing a non-reset `rot` stops folding with `rotate carries no state snapshot`, not only logs carrying a chain `rev` (which now fail as an unknown critical event). Logs whose only rotates are blind resets still fold. Rebuild an affected log by re-issuing its rotates with snapshots from the seed, or recover the profile with a reset.
  - `foldLog` takes a `ControllerLog` (`{ chain, events }`) instead of an event array, and returns `head`, `applied`, `pending` and `rejected` beside `states`; `KeyState` gains `members`, `epoch` and `saturated`. `loadLog`, `createControllerIdentity` and `createControllerIdentityWithKey` take a `ControllerLog` too.
  - `LogStore` replaces `set` with an atomic `merge(did, update)`; `authoritativeStates` is replaced by `authoritativeLog`, which remembers only the chain and the current epoch's applied events.
  - `resolveBranches` takes root chains and compares them from the top generation's reset.

  - Removed exports beyond those above: the `CAPABILITY_REVOKE_NEEDS_ASYNC_FOLD`, `CAPABILITY_REVOKE_NEEDS_VERIFIER`, `CAPABILITY_VERIFIER_FAILED`, `CAPABILITY_VERIFIER_MALFORMED_ANSWER` and `REVOKE_NOT_SIGNED_BY_AUDIENCE` reasons, and the `CreateRevokeOptions`, `VerifyCapabilityParams`, `CapabilityAuthorisation` and `FoldOptions` types.

  Added:

  - Builders and checks: `createAdd`, `createRenew`, `createRemove`, `createRevoke` (epoch), `epochHeads` (the parents a new epoch event names, at most `MAX_EVENT_PARENTS`), `snapshotOf`, `isMemberEntry`, `isEpochEventShape`, `verifyEpochSignature`, `isControllerLog`.
  - Logs and memory: `authoritativeLog` with its `AuthoritativeLogParams` / `AuthoritativeLog` types, `mergeLogs`, `pruneLog`, and the `ControllerLog` type. Held epoch events are not re-verified on each resolution, and a resolution that learns nothing new hands back the stored log itself, which a `LogStore` treats as "nothing to write".
  - Resolution: the `ControllerResolver` type; `createControllerResolver` gains `resolveMember` and `frozen()`; a saturated epoch fails every resolution closed (`EPOCH_SATURATED`) until root settles, and a member that is not effective is refused with `MEMBER_NOT_EFFECTIVE`.
  - Types `AddEvent`, `RenewEvent`, `RemoveEvent`, `EpochEvent`, `EpochEventCommon`, `EpochEventType`, `EpochSigner`, `CreateAddParams`, `CreateRenewParams`, `CreateRemoveParams`, `CreateRevokeParams`, `MemberEntry`, `MemberState`, `StateSnapshot`.
  - Limits `MAX_EPOCH_EVENTS`, `MAX_LOG_EVENTS`, `MAX_EVENT_PARENTS`, `MAX_EVENT_BYTES`, `MAX_EVENT_SIGNATURES`, `MAX_FAILED_SIGNATURES`, `DEFAULT_LEASE_SECONDS`.
  - Reasons `LOG_TOO_LARGE`, `TOO_MANY_FAILED_SIGNATURES` (an input whose signatures fail past `MAX_FAILED_SIGNATURES` is refused whole), `LOG_UNFOLDABLE`, `MALFORMED_LOG`, `ROTATE_NEEDS_SNAPSHOT`, `SNAPSHOT_MALFORMED`, `SNAPSHOT_MEMBER_KEY_IS_ROOT`, `SNAPSHOT_MEMBER_DID_MISMATCH`, `SNAPSHOT_DROPS_RETIRED_KEY`.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.6.0

## 0.1.0

### Minor Changes

- Add provideControllerIdentity: a high-level utility that resolves a did:kokuin: FullIdentity (signing + decryption) from a keystore KeyEntry and a LogStore, generating on first use and restoring afterwards. Seed-based controller identities now return FullIdentity, and a didFor helper computes the DID without signing an inception.

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.5.0
