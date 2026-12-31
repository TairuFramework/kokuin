# @kokuin/oauth

## 0.9.3

### Patch Changes

- Read the time of the device flow from the runtime, and derive the identity keys in parallel.

## 0.9.2

### Patch Changes

- Device code sign-in retries failed requests and body reads. It also retries HTTP 5xx responses with no OAuth code, `server_error` or `temporarily_unavailable`. Consecutive failures double the wait up to 60 seconds while respecting longer server intervals. If the code expires before the server answers, the expiry error includes the last failure as its cause.

## 0.9.1

### Patch Changes

- Report token, capability, controller, record, vault and OAuth failures with shared categories and reasons. Keep existing messages. The `VaultErrorCode` type is gone and `VaultError.code` now holds a `KK` category code, with the old value in `data.reason`.

  `VaultErrorParams` is now `CodedErrorParams`, and `VaultErrorOptions` no longer has `code`.

  Many errors that were plain now have the name `CodedError` and a `code`. Update any check for `error.name === 'Error'` or for a missing `code`.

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

## 0.7.8

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

## 0.7.7

### Patch Changes

- `createClientAssertion` throws when `lifetimeSeconds` is not a positive integer, instead of signing an assertion that is already expired or has a malformed `exp`.

## 0.7.6

### Patch Changes

- Add the OAuth client credentials grant with `private_key_jwt` client authentication (EdDSA and ES256): `createClientAssertion`, `createWebCryptoAssertionSigner` and `requestClientCredentialsToken`.

## 0.7.5

### Patch Changes

- `createHTTPBrokerTransport` accepts `baseURL` as a string or a function (sync or async) that runs on every request, so the broker address can be resolved lazily.

- Add `requestOAuthJSON`, which returns the status and parsed body, accepts custom headers and does not throw on a non-2xx status (`fetchOAuthJSON` now wraps it). `buildAuthorizationURL` takes an optional `codeChallenge`. The loopback check now comes from `@sozai/http-util`, so `*.localhost` no longer counts as loopback.

## 0.7.4

### Patch Changes

- `buildAuthorizationURL` omits the `scope` parameter when no scopes are requested, rather than sending an empty `scope=` that strict authorization servers reject (RFC 6749 makes `scope` optional).

## 0.7.3

### Patch Changes

- `fetchOAuthJSON` resolves `undefined` for an empty (or whitespace-only) success body by default, as RFC 7009 token revocation answers `200` with no content. Pass `allowEmpty: false` to reject it as invalid JSON. Token endpoints that answer empty now fail with `OAuth token response was not an object`.

## 0.7.2

### Patch Changes

- `exchangeCode` and `refreshToken` accept `extraParams` (for example `resource` per RFC 8707, or `scope`), which never override the grant's own fields. `fetchOAuthJSON` accepts `method: 'GET'` for metadata reads with no body. The loopback rule now also accepts `http` on `*.localhost` hosts.

## 0.7.1

### Patch Changes

- Device authorization grant (RFC 8628): `startDeviceAuthorization` requests a device and user code, and `pollDeviceToken` polls the token endpoint, honouring `interval`, `slow_down`, `authorization_pending`, `expires_in` and an abort signal.

  Broker mode: a provider can route authorize, code exchange and refresh through an `OAuthBrokerTransport` instead of calling the provider directly, so a server holds the client secret. `createHTTPBrokerTransport` implements the HTTP contract (`POST {baseURL}/oauth/{provider}/authorize` and `/token`). The pending authorization record keeps the broker's `transactionToken`. `StartAuthorizationParams`, `CompleteAuthorizationParams` and `RefreshTokenParams` are exported.

## 0.7.0

### Minor Changes

- Use named params objects for public signatures and constructors. Export their named types. Preserve behaviour and update migration references.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.
