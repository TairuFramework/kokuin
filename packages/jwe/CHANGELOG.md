# @kokuin/jwe

## 0.7.2

### Patch Changes

- Adopt the published Sozai package split. Remove the token concatBytes export - import concatBytes from @sozai/bytes and pass an array of parts.

- Updated dependencies:
  - @kokuin/token@0.8.0

## 0.7.1

### Patch Changes

- Forward optional `yield: false` through signed envelope wrapping and unwrapping. Preserve default yielding, signed content, and verification checks.

## 0.7.0

### Minor Changes

- Pass crypto through UnwrapOptions for signed-envelope verification, including both nested JWE/JWS modes. Default reverification is strict. Wrapping retains identity-owned signing.

  All public APIs with two or more arguments now take one flat params object. Options fields sit at the top level.

### Patch Changes

- Updated dependencies:
  - @kokuin/crypto@0.7.0
  - @kokuin/token@0.7.0

## 0.1.1

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.6.0

## 0.1.0

### Patch Changes

- Updated dependencies:
  - @kokuin/token@0.5.0
