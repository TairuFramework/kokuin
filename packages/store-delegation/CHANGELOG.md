# @kokuin/store-delegation

## 0.7.5

### Patch Changes

- Add atomic delegation token install and revoke batches with store-owned HLC stamping and injectable wall clocks. Serialize concurrent batches and seed clocks above all stored conflict candidates.

## 0.7.4

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.3

### Patch Changes

- Accept optional Unix-second `atTime` values for signed revocations and delegation revocation time checks.

  Accept optional Unix-second `atTime` for capability creation parent verification and expiry checks.

  Accept caller write times for controller observations and merges, delegation arbitration, and revocation persistence.

## 0.7.2

### Patch Changes

- Add optional SQL-enforced token body byte limits to held-token pages, with an oversized-row indication that preserves the request cursor.

- Add SQL held-token count and byte statistics, plus bounded keyset pages with the same audience, expiry, supersession and grantor-qualified revocation filters as getHeldTokens.

## 0.7.1

### Patch Changes

- Include tokens expiring exactly at the query time in held-token and unrevoked superseded-token lookups, matching token verification.

- Forward per-call yield overrides through delegation revocation checkers and verdicts. Honour record context yield overrides in vault authorization and visibility hooks, retaining construction policies when omitted.

## 0.7.0

### Minor Changes

- Pass crypto through createDelegationRevocationChecker options. The checker captures provider policy and forwards it through tracked revocation backend and resolver wrappers.

  Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/capability@0.7.0
  - @kokuin/token@0.7.0

## 0.3.0

### Minor Changes

- Breaking: `createDelegationStore(db, adapter, context)` takes the hozon store context, and `0-init` is rewritten (primary key `(grantor, audience, resource, jti)`, `superseded` column, partial unique index on the active key; reset the database). A losing or replaced grant is kept as superseded so a delivered JTI stays revocable; active reads filter superseded rows, JTI lookups include them. Arbitration is serialised per logical key, also within one transaction. New `listUnrevokedSupersededTokens`.

  Requires `@hozon/db` ^0.5.0 and `@hozon/adapter` ^0.2.1.

## 0.2.0

### Minor Changes

- Align with the breaking @hozon/db 0.4.0 and @hozon/adapter 0.2.0 releases.

- Updated dependencies:
  - @hozon/adapter@0.2.0
  - @hozon/db@0.4.0

## 0.1.1

### Patch Changes

- Requires `@hozon/db` `^0.3.0` (was `^0.2.3`).

- Updated dependencies:
  - @kokuin/capability@0.5.0
  - @kokuin/token@0.6.0
