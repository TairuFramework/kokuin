import type { DIDDoc } from '../src/peer4.js'
import fixtures from './fixtures/device-documents.json' with { type: 'json' }

export function deviceDocument(): DIDDoc {
  const valid = fixtures[0]
  if (valid == null) throw new Error('Missing device document fixture')
  return structuredClone(valid.doc)
}

export function withDeviceKeys(doc: DIDDoc): DIDDoc {
  const fixture = deviceDocument()
  return {
    ...doc,
    verificationMethod: [
      ...doc.verificationMethod,
      ...fixture.verificationMethod.slice(1).map((method) => ({
        ...method,
        id: method.id === '#key-1' ? '#device-kem' : '#device-authority',
      })),
    ],
    keyAgreement: ['#device-kem'],
    assertionMethod: ['#device-authority'],
  }
}
