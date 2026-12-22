import { VaultErrors } from '@kokuin/vault'

type VaultReason = keyof typeof VaultErrors.definitions

export function isVaultError(error: unknown, ...reasons: Array<VaultReason>): boolean {
  return VaultErrors.isDirect(error, ...reasons)
}
