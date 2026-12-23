import { defineErrors } from '@sozai/error'

export const VaultErrors = defineErrors('KK', {
  VAULT_FACTOR_UNAVAILABLE: 'unavailable',
  VAULT_FACTORS_INVALID: 'invalid',
  VAULT_SUITE_UNSUPPORTED: 'unsupported',
  VAULT_TAMPERED: 'invalid',
  VAULT_SECRET_REJECTED: 'unauthenticated',
  VAULT_PIN_REJECTED: 'unauthenticated',
  VAULT_RECORD_PAYLOAD_INVALID: 'invalid',
})
