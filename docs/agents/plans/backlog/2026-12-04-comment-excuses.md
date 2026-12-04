# kokuin — hacks surfaced by the comment cleanup

These items record the hacks identified by the repository-wide comment audit without changing source files.

Line numbers point to `5bc97d0`. The comments are still in place; strip them with the cleanup-comments skill once open work in this repo has landed.

## @kokuin/browser

- `packages/browser/src/identity.ts:30`, `packages/browser/src/utils.ts:4` — Browser storage persists the raw X25519 agreement scalar, exposing signing and decryption authority to an IndexedDB reader despite the non-extractable signing key. — Restore non-extractable agreement-key persistence once WebKit supports it, with a migration that preserves existing identity keys.

## @kokuin/capability

- `packages/capability/test/controller-deny.test.ts:449`, `packages/capability/test/controller-deny.test.ts:500` — Resolver wrappers force optional historic-resolution results through as never, hiding an undefined return from the required resolver contract. — Narrow the historic resolver once with an explicit availability check, then forward the bound function without optional chaining or as never.

## @kokuin/controller

- `packages/controller/src/canonical.ts:108` — canonicalBytes asserts the canonicalizer returned a string instead of narrowing its optional result. — Check the canonicalizer result explicitly and throw on undefined before encoding.
- `packages/controller/src/epoch.ts:524`, `packages/controller/src/epoch.ts:573` — The epoch traversal asserts map lookups are present, hiding invariant failures as later runtime errors. — Narrow each lookup with a required-entry helper that throws when the candidate or count is missing.
- `packages/controller/src/resolver.ts:93` — An awaited same-DID re-entry joins its own in-flight fold and deadlocks until a consumer timeout ends the request. — Detect recursive resolution in the active call context and reject it while retaining sharing for independent concurrent requests.
- `packages/controller/src/supersede.ts:28`, `packages/controller/src/supersede.ts:44` — The no-valid-branch result carries fabricated Duplicity positions and empty digest strings despite having a failure discriminator. — Make failure results a discriminated union whose no-valid-branch arm has no duplicity field.
- `packages/controller/src/supersede.ts:155` — An allegedly unreachable contender state silently chooses the first branch, hiding a broken branch-selection invariant. — Throw an explicit internal invariant error when no contender extends the common prefix.
- `packages/controller/test/conformance.test.ts:110` — The conformance runner adapter suppresses matcher incompatibility with a double type assertion. — Provide a typed expect wrapper that returns the narrow conformance matcher surface.
- `packages/controller/test/conformance.test.ts:145` — The conformance implementation suppresses a real parameter-variance mismatch with a double type assertion. — Introduce typed per-method adapters that accept conformance wire shapes and validate or narrow them before calling the controller.
- `packages/controller/test/encrypt-to-profile.test.ts:97` — The encryption test matches several upstream error-message spellings to survive dependency version changes. — Assert a stable authentication-failure classification through the crypto contract and exercise the supported provider.
- `packages/controller/test/fold-memo.test.ts:288` — The fixture moves an unsupported cap field into an inferred variable to bypass an excess-property error. — Construct untrusted wire fixtures through an explicit unknown-input fixture boundary.
- `packages/controller/test/kid-classification.test.ts:16` — The forged-token fixture asserts a partial object is SignedToken although it omits the required signed data. — Build the compact token directly from encoded header and payload segments instead of asserting the partial object is signed.

## @kokuin/crypto-native

- `packages/crypto-native/nitrogen/generated/ios/KokuinCryptoAutolinking.swift:10` — Generated Swift bindings use a class as a namespace while a TODO defers the intended non-instantiable representation. — Update Nitrogen's namespace generator to use a non-instantiable representation supported by the project's Swift compiler, then regenerate bindings.

## @kokuin/expo

- `packages/expo/src/entry.ts:75` — Expo's synchronous remove method returns before deletion completes and only logs deletion failures. — Expose deletion through an awaited asynchronous API and remove or explicitly replace the fire-and-forget synchronous method.

## @kokuin/node

- `packages/electron/src/store.ts:26`, `packages/node/src/entry.ts:23`, `packages/node/src/store.ts:21`, `packages/token/src/keystore.ts:26`, `tests/e2e-node/test/race.test.ts:99` — Node and Electron key provisioning permits an unlocked cross-process create that can return a lost key or throw a duplicate-item error. — Require or derive a stable local lock path for shared storage, and make every provision path enforce cross-process exclusion.

## @kokuin/store-delegation

- `packages/store-delegation/src/api.ts:499` — Held-token paging casts nullable outer-join rows to DelegationToken, relying on query relationships that the result type does not establish. — Narrow complete joined rows through a checked conversion before returning tokens, preserving the oversized-marker branch separately.
- `packages/store-delegation/src/migrations.ts:12` — The migration recreates a structural column-builder contract because @hozon/db does not expose the required Kysely builder type. — Expose the supported column-builder type or collation helper through Hozon's public API and consume that contract.
- `packages/store-delegation/src/revocation-checker.ts:54` — The exported revocation backend implements add as a successful no-op solely to satisfy a writable interface, so callers can mistake dropped writes for persistence. — Split the read-only revocation lookup contract from writable backends and let the checker accept the read-only contract.
- `packages/store-delegation/src/revocation-checker.ts:99`, `packages/store-delegation/src/revocation-checker.ts:172`, `packages/store-delegation/test/revocation-checker.test.ts:328` — The store adapter intercepts dependency faults and inspects resolver argument shapes to recover failures that capability checking can swallow before returning normally. — Give capability checking an explicit clear, revoked or indeterminate verdict that preserves relevant dependency failures, then consume it without fault-interception wrappers.
- `packages/store-delegation/test/cases.ts:5` — Migration tests reach directly into Kysely's migrator because Hozon's public API does not expose an isolated migration runner. — Expose an isolated migration-testing entry point from Hozon and use it to test the migration without invoking store-factory repairs.
- `packages/store-delegation/test/cases.ts:1241`, `packages/store-delegation/test/cases.ts:1690` — Purge tests compensate for shared database state by draining rows left by earlier tests before asserting deletion counts. — Give purge scenarios isolated database state so their counts and cleanup do not depend on earlier tests.
- `packages/store-delegation/test/delegation.test.ts:5` — The package bypasses TypeScript's source-root boundary through a runtime URL import and a cast of the integration harness. — Expose the shared integration harness through a typed private workspace package or another supported typed entry point.

## @kokuin/token

- `packages/jwe/src/index.ts:288`, `packages/token/src/did.ts:333` — DID recognition duplicates prefix checks and routes around isPeer4 because its broad string predicate narrows valid non-peer strings to never. — Change isPeer4 to a boolean classifier or a precise branded DID predicate, then reuse it without narrowing workarounds.
- `packages/capability/test/controller-deny.test.ts:486`, `packages/token/src/method.ts:69` — A resolver wrapper can omit optional resolveDenySet and silently disable revocation enforcement while still satisfying DIDMethodResolver. — Model revocation support explicitly and require revocation-capable resolvers and wrappers to supply their deny-set method.

## e2e-web

- `tests/e2e-web/src/main.tsx:10` — The web fixture forces a DOM element through React Native's opaque RootTag using a double assertion. — Give the web entry point the react-native-web registration contract or introduce a typed platform adapter.

## integration-tests

- `tests/integration/test/concurrency.test.ts:126` — The controller-store concurrency fixture casts unsigned marker objects to SignedEvent instead of constructing valid signed events. — Build minimal real signed epoch events outside the contended section and retain the concurrency schedule.

## kokuin-controller (Rust)

- `crates/kokuin-controller/src/canonical.rs:46` — digest_of returns an empty string in release builds when canonicalisation fails, hiding an invalid digest behind a debug-only assertion. — Return and propagate Option or Result, or accept a validated canonical value, so failure never fabricates an identifier.
