import { VaultErrors } from '@kokuin/vault'
import { findCodedErrors } from '@sozai/error'

type VaultReason = keyof typeof VaultErrors.definitions

export function isVaultError(error: unknown, ...reasons: Array<VaultReason>): boolean {
  return (
    findCodedErrors(error).some((item) => item.error === error) && VaultErrors.is(error, ...reasons)
  )
}
