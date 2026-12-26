import { b64uFromUTF, fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { describe, expect, test } from 'vitest'

import { type RecordClaim, rangeLeaf, recordSignerKey } from '../src/index.js'

const issuer = 'did:key:z6MkmhahmWgUjZ871fDEhAvPN7fwyKK2MQNpNBoE6Cyi84JC'
const claim: RecordClaim = {
  type: 'credential.entry',
  owner: 'owner',
  id: 'one',
  hlc: '2026-12-26T00:00:00.000Z-0000-node',
  payloadDigest: 'digest',
  deleted: false,
  meta: {},
}

const malformed: Array<[string, string]> = [
  ['null', b64uFromUTF('null')],
  ['an array', b64uFromUTF('["one"]')],
  ['a number', b64uFromUTF('42')],
  ['not JSON', b64uFromUTF('{')],
  ['wrong UTF-8', toB64U(new Uint8Array([123, 34, 255, 34, 125]))],
  ['nested deeper than 128', b64uFromUTF(`{"x":${'['.repeat(129)}${']'.repeat(129)}}`)],
]

describe('recordSignerKey()', () => {
  test('reads the key ID when the header has one', () => {
    const header = b64uFromJSON({ typ: 'JWT', alg: 'EdDSA', kid: '#key-0' })
    expect(recordSignerKey({ issuer, opJWT: `${header}.e30.AA` })).toBe(`${issuer}#key-0`)
    const plain = b64uFromJSON({ typ: 'JWT', alg: 'EdDSA' })
    expect(recordSignerKey({ issuer, opJWT: `${plain}.e30.AA` })).toBe(issuer)
  })

  test.each(malformed)('names no key for a header that is %s', (_, header) => {
    expect(recordSignerKey({ issuer, opJWT: `${header}.e30.AA` })).toBeNull()
  })
})

describe('rangeLeaf()', () => {
  async function leafOf(payload: string) {
    const header = b64uFromJSON({ typ: 'JWT', alg: 'EdDSA' })
    const opHash = toB64U(new Uint8Array(32))
    const copy = { ...claim, payload: fromUTF('x'), opHash, opJWT: `${header}.${payload}.AA` }
    return await rangeLeaf({
      policy: { kind: 'immutable' },
      decision: { key: claim, decisionHLC: claim.hlc, contentDigest: opHash, copies: [copy] },
    })
  }

  test('reads the claim of a copy', async () => {
    const payload = b64uFromJSON({ iss: issuer, claim: b64uFromJSON(claim) })
    expect(await leafOf(payload)).toMatchObject({ id: 'one', signers: [issuer] })
  })

  test.each(malformed)('has no leaf for a copy whose payload is %s', async (_, payload) => {
    expect(await leafOf(payload)).toBeNull()
  })
})
