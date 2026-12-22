import { expect, test } from 'vitest'

import { fetchOAuthJSON } from '../src/http.js'

test.each(['stream', 'text'])('limits the response size with %s', async (mode) => {
  const response = new Response('123')
  if (mode === 'text')
    Object.defineProperties(response, { body: { value: null }, text: { value: async () => '123' } })
  await expect(
    fetchOAuthJSON({
      method: 'GET',
      url: 'https://example.org',
      runtime: { fetch: async () => response },
      maxBytes: 2,
    }),
  ).rejects.toMatchObject({
    message: 'OAuth response exceeded 2 bytes',
    code: 'KK02',
    data: { reason: 'OAUTH_RESPONSE_TOO_LARGE' },
  })
})
