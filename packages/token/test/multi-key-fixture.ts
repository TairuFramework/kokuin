import type { DIDDoc } from '../src/peer4.js'
import fixtures from './fixtures/multi-key-documents.json' with { type: 'json' }

export function multiKeyDocument(): DIDDoc {
  const valid = fixtures[0]
  if (valid == null) throw new Error('Missing multi-key document fixture')
  return structuredClone(valid.doc)
}

export function withMultiKeySet(doc: DIDDoc): DIDDoc {
  const fixture = multiKeyDocument()
  return {
    ...doc,
    verificationMethod: [
      ...doc.verificationMethod,
      ...fixture.verificationMethod.slice(1).map((method) => ({
        ...method,
        id: method.id === '#key-1' ? '#multi-kem' : '#multi-authority',
      })),
    ],
    keyAgreement: ['#multi-kem'],
    assertionMethod: ['#multi-authority'],
  }
}
