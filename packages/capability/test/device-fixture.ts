import type { DIDDoc } from '@kokuin/token'

import fixtures from '../../token/test/fixtures/device-documents.json' with { type: 'json' }

export function deviceDocument(): DIDDoc {
  const valid = fixtures[0]
  if (valid == null) throw new Error('Missing device document fixture')
  return structuredClone(valid.doc)
}
