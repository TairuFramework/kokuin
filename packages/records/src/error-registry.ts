import { defineErrors } from '@sozai/error'

export const RecordErrors = defineErrors('KK', {
  RECORD_SOURCE_CHANGED: 'conflict',
  RECORD_CONTENT_REFUSED: 'invalid',
})
