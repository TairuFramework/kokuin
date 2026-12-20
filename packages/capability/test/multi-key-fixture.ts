import type { DIDDoc } from '@kokuin/token'

import fixtures from '../../token/test/fixtures/multi-key-documents.json' with { type: 'json' }

export function multiKeyDocument(): DIDDoc {
  const valid = fixtures[0]
  if (valid == null) throw new Error('Missing multi-key document fixture')
  return structuredClone(valid.doc)
}
