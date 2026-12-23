import { defineErrors } from '@sozai/error'

export const StoreVaultErrors = defineErrors('KK', {
  VAULT_NOT_AUTHORIZED: 'denied',
  VAULT_NOT_FOUND: 'notFound',
  VAULT_KEY_LOCKED: 'unauthenticated',
  VAULT_REPAIR_PENDING: 'unavailable',
  VAULT_SECRET_UNVERIFIABLE: 'conflict',
  VAULT_SUPERSEDED_BRANCH: 'conflict',
  VAULT_MODE_CONFLICT: 'conflict',
  VAULT_WRITE_CONFLICT: 'conflict',
})
