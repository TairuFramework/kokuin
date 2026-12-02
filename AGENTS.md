# kokuin

> Conventions: `kigu:conventions` skill (canonical -- do not restate).
> Stack map / sibling docs: `kigu:stack-map` skill.

## What this repo is

刻印 ("engraved seal") -- the identity / auth / keys layer. Depends downward on `@sozai`;
consumed by `@enkaku` (RPC) and `@kumiai` (MLS).

Identity primitives: JWT-style tokens, JWE encryption, capabilities, `did:kokuin:` controller key
event logs, and keystores per runtime (browser, node, electron, expo, deterministic HD,
ledger-device). Four supporting packages: `@kokuin/otel` (tracer factory and span/attribute
names), `@kokuin/keystore-conformance` and `@kokuin/controller-conformance` (both private -- the
framework-agnostic suites that enforce the `KeyStore` / `KeyEntry` and controller contracts), and
`@kokuin/test-utils` (private -- test helpers shared by packages, such as the golden vector check).

End-to-end suites live under `tests/` (`e2e-electron`, `e2e-expo`, `e2e-node`, `e2e-web`,
`ledger`). `pnpm-workspace.yaml` includes `tests/*` as workspace packages.

`apps/ledger` is the on-device BOLOS firmware (C, Ledger Nano S+/X) paired with
`@kokuin/ledger-device` over APDU -- not a pnpm package, built via its own Docker/Makefile.
The APDU protocol versions in lockstep with the host-side package.

## Guardrails

See the `kigu:conventions` skill. Repo-specific only:
- pnpm only.
- Cross-repo deps (`@sozai/*`) are published `^` ranges, never `workspace:`.
- Releases use pnpm's built-in versioning (`pnpm change`, `pnpm version -r`, `pnpm run release`),
  configured under `versioning:` in `pnpm-workspace.yaml`. No changesets.
- Every private package must be listed in `versioning.ignore` by exact name -- globs are not
  supported, and an omitted one makes `pnpm change status` / `pnpm version -r` crash as soon as a
  bump has to propagate into it.
- token, capability, browser, node, and deterministic are bumped together by releaser judgement,
  not a `versioning.fixed` group -- pnpm cascades a patch through the internal workspace
  dependency graph on its own. `expo`, `electron`, and `ledger-device` are SDK/hardware-bound and
  float independently. Aligning every published package at 0.7.0 was a one-off exception.
- Run `pnpm run release` on macOS with Xcode and Android NDK 27.1.12297006. It rebuilds stale
  `@kokuin/crypto-native` binaries before publishing anything, so a failed build publishes nothing.
  It also needs a successful `crypto-napi-prebuilds.yml` run for the exact release commit, and an
  authenticated `gh`. It downloads those binaries and verifies their attestations.
- Store methods (`@kokuin/store-*`) use `withStoreTransaction` from `@hozon/db`, never
  `.transaction()`: it joins an enclosing transaction instead of nesting one. No statement binds
  more than 500 parameters.
- All dev tooling and shared config comes from `@kigu/dev`. Extend `@kigu/dev/tsconfig.json`,
  `["@kigu/dev/biome.json"]`, and `@kigu/dev/swc.json`.
