import { concatBytes } from '@sozai/bytes'
import { expect, test, vi } from 'vitest'

import { audienceConfirmation } from '../src/controller.js'

vi.mock('@sozai/bytes', { spy: true })

test('refuses prototype names before concatenating an audience key', () => {
  vi.mocked(concatBytes).mockClear()
  expect(() => {
    audienceConfirmation({ alg: 'constructor', publicKey: new Uint8Array(32) })
  }).toThrow(new Error('Unsupported signature algorithm'))
  expect(concatBytes).not.toHaveBeenCalled()
})
