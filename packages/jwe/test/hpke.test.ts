import { describe, expect, test } from 'vitest'

import { hpkeKeySchedule, hpkeOpen, hpkeSeal, JOSE_HPKE_INFO } from '../src/hpke.js'

const hex = (value: string) => Uint8Array.from(Buffer.from(value, 'hex'))
const vector = {
  shared_secret:
    '776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98add2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818',
  info: '4f6465206f6e2061204772656369616e2055726e',
  key: '751e346ce8f0ddb2305c8a2a85c70d5cf559c53093656be636b9406d4d7d1b70',
  base_nonce: '55ff7a7d739c69f44b25447b',
  exporter_secret:
    'e4ff9dfbc732a2b9c75823763c5ccc954a2c0648fc6de80a58581252d0ee3215388a4455e69086b50b87eb28c169a52f42e71de4ca61c920e7bd24c95cc3f992',
}

describe('HPKE base mode', () => {
  test('key schedule matches the RFC 9180 A.6.1 base-mode vector', () => {
    const schedule = hpkeKeySchedule({
      sharedSecret: hex(vector.shared_secret),
      info: hex(vector.info),
      kemID: 0x0012,
    })
    expect(schedule.key).toEqual(hex(vector.key))
    expect(schedule.baseNonce).toEqual(hex(vector.base_nonce))
    expect(schedule.exporterSecret).toEqual(hex(vector.exporter_secret))
  })

  test('seal then open round-trips with the X-Wing suite id', () => {
    const sharedSecret = new Uint8Array(32).fill(7)
    const plaintext = new Uint8Array(32).fill(42)
    expect(JOSE_HPKE_INFO).toEqual(
      Uint8Array.from(Buffer.from('4a4f53452d48504b452072637074ff4132353647434dff', 'hex')),
    )
    const ciphertext = hpkeSeal({ sharedSecret, plaintext })
    expect(ciphertext.length).toBe(48)
    expect(hpkeOpen({ sharedSecret, ciphertext })).toEqual(plaintext)
    ciphertext[0] = (ciphertext[0] ?? 0) ^ 1
    expect(() => hpkeOpen({ sharedSecret, ciphertext })).toThrow()
  })
})
