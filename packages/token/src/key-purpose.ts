export type SigningKeyPurpose = 'write' | 'authority'

export function assertSigningKeyPurpose(
  keyPurpose: unknown,
): asserts keyPurpose is SigningKeyPurpose {
  if (keyPurpose !== 'write' && keyPurpose !== 'authority') throw new Error('Invalid key purpose')
}
