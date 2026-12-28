import { afterEach, describe, expect, test, vi } from 'vitest'

import {
  type DeviceAuthorization,
  type OAuthProviderDefinition,
  OAuthTokenError,
  pollDeviceToken,
  refreshToken,
  startDeviceAuthorization,
} from '../src/index.js'
import { fakeRuntime } from './fake-runtime.js'

const definition: OAuthProviderDefinition = {
  name: 'example',
  mode: 'native',
  clientID: 'cid',
  authorizationEndpoint: 'https://provider.test/authorize',
  deviceAuthorizationEndpoint: 'https://provider.test/device',
  tokenEndpoint: 'https://provider.test/token',
}
const tokens = { access_token: 'AT', token_type: 'Bearer', refresh_token: 'RT' }

function authorization(): DeviceAuthorization {
  return {
    deviceCode: 'DEVICE',
    userCode: 'USER',
    verificationURI: 'https://provider.test/verify',
    expiresAt: Date.now() + 600_000,
    intervalMS: 5000,
  }
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

afterEach(() => vi.useRealTimers())

describe('startDeviceAuthorization()', () => {
  test('starts device authorization with client_id and scope', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(1_000_000)
    const runtime = fakeRuntime({
      fetch: async (url, init) => {
        expect(String(url)).toBe('https://provider.test/device')
        expect(init?.method).toBe('POST')
        expect(init?.headers).toMatchObject({
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        })
        expect(String(init?.body)).toBe('client_id=cid&scope=a+b')
        return json({
          device_code: 'DEVICE',
          user_code: 'USER',
          verification_uri: 'https://provider.test/verify',
          expires_in: 600,
        })
      },
    })
    expect(await startDeviceAuthorization({ definition, runtime, scopes: ['a', 'b'] })).toEqual({
      deviceCode: 'DEVICE',
      userCode: 'USER',
      verificationURI: 'https://provider.test/verify',
      expiresAt: 1_600_000,
      intervalMS: 5000,
    })
  })

  test('maps an explicit interval and verification_uri_complete', async () => {
    const result = await startDeviceAuthorization({
      definition,
      runtime: fakeRuntime({
        fetch: async () =>
          json({
            device_code: 'DEVICE',
            user_code: 'USER',
            verification_uri: 'https://provider.test/verify',
            verification_uri_complete: 'https://provider.test/verify?code=USER',
            expires_in: 600,
            interval: 2,
          }),
      }),
      scopes: [],
    })
    expect(result.intervalMS).toBe(2000)
    expect(result.verificationURIComplete).toBe('https://provider.test/verify?code=USER')
  })

  test('rejects when the definition has no deviceAuthorizationEndpoint', async () => {
    await expect(
      startDeviceAuthorization({
        definition: { ...definition, deviceAuthorizationEndpoint: undefined },
        runtime: fakeRuntime({
          fetch: async () => {
            throw new Error('unexpected HTTP')
          },
        }),
        scopes: [],
      }),
    ).rejects.toThrow(/deviceAuthorizationEndpoint/)
  })

  test.each([
    null,
    {},
    { device_code: '', user_code: 'USER', verification_uri: 'https://verify', expires_in: 600 },
    { device_code: 'D', user_code: 'U', verification_uri: 'https://verify', expires_in: -1 },
    { device_code: 'D', user_code: 'U', verification_uri: 'https://verify', expires_in: '600' },
    {
      device_code: 'D',
      user_code: 'U',
      verification_uri: 'https://verify',
      expires_in: 600,
      interval: 0,
    },
    {
      device_code: 'D',
      user_code: 'U',
      verification_uri: 'https://verify',
      expires_in: 600,
      interval: null,
    },
  ])('rejects malformed device authorization response %j', async (body) => {
    await expect(
      startDeviceAuthorization({
        definition,
        runtime: fakeRuntime({ fetch: async () => json(body) }),
        scopes: [],
      }),
    ).rejects.toThrow()
  })
})

describe('pollDeviceToken()', () => {
  test.each([200, 400])(
    'polls until success, honouring authorization_pending and slow_down (HTTP %i)',
    async (status) => {
      const responses = [
        json({ error: 'authorization_pending' }, status),
        json({ error: 'slow_down' }, status),
        json(tokens),
      ]
      const sleeps: Array<number> = []
      const runtime = fakeRuntime({
        fetch: async (url, init) => {
          expect(String(url)).toBe('https://provider.test/token')
          expect(init?.method).toBe('POST')
          expect(Object.fromEntries(new URLSearchParams(String(init?.body)))).toEqual({
            grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
            device_code: 'DEVICE',
            client_id: 'cid',
          })
          const response = responses.shift()
          if (!response) throw new Error('unexpected poll')
          return response
        },
      })
      expect(
        await pollDeviceToken({
          definition,
          runtime,
          authorization: authorization(),
          sleep: async (ms) => {
            sleeps.push(ms)
          },
        }),
      ).toEqual(tokens)
      expect(sleeps).toEqual([5000, 10000])
    },
  )

  test.each([
    [
      'a lost connection',
      () => {
        throw new TypeError('fetch failed')
      },
    ],
    [
      'a request timeout',
      () => {
        throw new DOMException('timed out', 'TimeoutError')
      },
    ],
    [
      'a plain fetch error',
      () => {
        throw new Error('fetch failed')
      },
    ],
    [
      'a relay timeout',
      () => {
        throw new DOMException('timeout', 'AbortError')
      },
    ],
    [
      'a stream error',
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new Error('read failed'))
            },
          }),
        ),
    ],
    [
      'a text error',
      () => {
        const response = new Response(null)
        response.text = async () => {
          throw new Error('read failed')
        }
        return response
      },
    ],
    ['HTTP 503 server_error', () => json({ error: 'server_error' }, 503)],
    ['HTTP 503 temporarily_unavailable', () => json({ error: 'temporarily_unavailable' }, 503)],
    ['HTTP 503', () => json({}, 503)],
    [
      'a lost connection while reading the body',
      () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              controller.error(new TypeError('connection lost'))
            },
          }),
        ),
    ],
  ])('polls again after %s', async (_, fail) => {
    let requests = 0
    const runtime = fakeRuntime({ fetch: async () => (++requests === 1 ? fail() : json(tokens)) })
    const sleep = vi.fn(async (_ms: number) => {})
    await expect(
      pollDeviceToken({ definition, runtime, authorization: authorization(), sleep }),
    ).resolves.toEqual(tokens)
    expect(sleep).toHaveBeenCalledExactlyOnceWith(10_000)
  })

  test.each([
    {
      replies: [503, 503, 'authorization_pending'],
      expected: [10_000, 20_000, 5000],
    },
    {
      replies: [503, 'slow_down', 503, 'authorization_pending', 503],
      expected: [10_000, 10_000, 20_000, 10_000, 20_000],
    },
  ])(
    'resets the lost request count after an answer for $replies',
    async ({ replies, expected }) => {
      const sleeps: Array<number> = []
      let index = 0
      const runtime = fakeRuntime({
        fetch: async () => {
          const reply = replies[index++]
          if (reply === undefined) return json(tokens)
          return typeof reply === 'number' ? json({}, reply) : json({ error: reply }, 400)
        },
      })
      await expect(
        pollDeviceToken({
          definition,
          runtime,
          authorization: authorization(),
          sleep: async (ms) => {
            sleeps.push(ms)
          },
        }),
      ).resolves.toEqual(tokens)
      expect(sleeps).toEqual(expected)
    },
  )

  test.each([
    {
      name: 'oversized body',
      response: json(tokens),
      maxBytes: 1,
      expected: { data: { reason: 'OAUTH_RESPONSE_TOO_LARGE' } },
    },
    {
      name: 'HTTP 500 denial',
      response: json({ error: 'access_denied' }, 500),
      maxBytes: 1024,
      expected: { code: 'access_denied' },
    },
  ])('$name ends polling after one request', async ({ response, maxBytes, expected }) => {
    const fetch = vi.fn(async () => response)
    const sleep = vi.fn(async () => {
      throw new Error('unexpected retry')
    })
    await expect(
      pollDeviceToken({
        definition,
        runtime: fakeRuntime({ fetch }),
        authorization: authorization(),
        maxBytes,
        sleep,
      }),
    ).rejects.toMatchObject(expected)
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(sleep).not.toHaveBeenCalled()
  })

  test('HTTP 503 slow_down raises the interval permanently', async () => {
    const replies = [
      json({ error: 'slow_down' }, 503),
      json({ error: 'authorization_pending' }, 400),
    ]
    const runtime = fakeRuntime({ fetch: async () => replies.shift() ?? json(tokens) })
    const sleeps: Array<number> = []
    await expect(
      pollDeviceToken({
        definition,
        runtime,
        authorization: authorization(),
        sleep: async (ms) => {
          sleeps.push(ms)
        },
      }),
    ).resolves.toEqual(tokens)
    expect(sleeps).toEqual([10_000, 10_000])
  })

  test.each([true, false])(
    'expiry keeps the last loss unless answered (answered: %s)',
    async (answered) => {
      vi.useFakeTimers()
      const last = new TypeError('second loss')
      let requests = 0
      const runtime = fakeRuntime({
        fetch: async () => {
          if (++requests === 1) throw new TypeError('first loss')
          if (answered) return json({ error: 'authorization_pending' }, 503)
          throw last
        },
      })
      const error = await pollDeviceToken({
        definition,
        runtime,
        authorization: { ...authorization(), expiresAt: Date.now() + 15_000 },
        sleep: async (ms) => {
          vi.setSystemTime(Date.now() + ms)
        },
      }).catch((failure: unknown) => failure)
      expect(error).toMatchObject({ code: 'expired_token' })
      expect(requests).toBe(2)
      expect(error instanceof Error && error.cause).toBe(answered ? undefined : last)
    },
  )

  test('a lost request never shortens a longer interval of the server', async () => {
    let requests = 0
    const runtime = fakeRuntime({
      fetch: async () => (++requests === 1 ? json({}, 503) : json(tokens)),
    })
    const sleep = vi.fn(async (_ms: number) => {})
    await pollDeviceToken({
      definition,
      runtime,
      authorization: { ...authorization(), intervalMS: 90_000 },
      sleep,
    })
    expect(sleep).toHaveBeenCalledExactlyOnceWith(90_000)
  })

  test('doubles the wait up to 60 s and stops when the code expires', async () => {
    vi.useFakeTimers()
    const sleeps: Array<number> = []
    const fetch = vi.fn(async () => json({}, 503))
    await expect(
      pollDeviceToken({
        definition,
        runtime: fakeRuntime({ fetch }),
        authorization: { ...authorization(), expiresAt: Date.now() + 135_000 },
        sleep: async (ms) => {
          sleeps.push(ms)
          vi.setSystemTime(Date.now() + ms)
        },
      }),
    ).rejects.toMatchObject({ code: 'expired_token' })
    expect(sleeps).toEqual([10_000, 20_000, 40_000, 60_000, 5000])
    expect(fetch).toHaveBeenCalledTimes(5)
  })

  test.each([
    ['an invalid token response', json({ token_type: 'Bearer' }), /access_token/],
    ['a response that is not JSON', new Response('oops'), /valid JSON/],
  ])('%s ends sign-in after one request', async (_, response, message) => {
    const fetch = vi.fn(async () => response)
    const sleep = vi.fn(async () => {
      throw new Error('unexpected retry')
    })
    await expect(
      pollDeviceToken({
        definition,
        runtime: fakeRuntime({ fetch }),
        authorization: authorization(),
        sleep,
      }),
    ).rejects.toThrow(message)
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(sleep).not.toHaveBeenCalled()
  })

  test.each(['http://provider.test/token', 'invalid URL'])(
    'rejects %s before polling',
    async (tokenEndpoint) => {
      const fetch = vi.fn(async () => json(tokens))
      const sleep = vi.fn(async () => {
        throw new Error('unexpected retry')
      })
      await expect(
        pollDeviceToken({
          definition: { ...definition, tokenEndpoint },
          runtime: fakeRuntime({ fetch }),
          authorization: authorization(),
          sleep,
        }),
      ).rejects.toThrow(/must use https|Invalid URL/)
      expect(fetch).not.toHaveBeenCalled()
      expect(sleep).not.toHaveBeenCalled()
    },
  )

  test('an abort during a failing request ends sign-in with the signal reason', async () => {
    const controller = new AbortController()
    const reason = new Error('cancelled')
    const runtime = fakeRuntime({
      fetch: async () => {
        controller.abort(reason)
        return json({ error: 'access_denied' }, 400)
      },
    })
    await expect(
      pollDeviceToken({
        definition,
        runtime,
        authorization: authorization(),
        signal: controller.signal,
      }),
    ).rejects.toBe(reason)
  })

  test.each(['expired_token', 'access_denied'])('rejects with %s', async (code) => {
    await expect(
      pollDeviceToken({
        definition,
        authorization: authorization(),
        runtime: fakeRuntime({ fetch: async () => json({ error: code }, 400) }),
      }),
    ).rejects.toMatchObject({ name: 'OAuthTokenError', code, status: 400 })
  })

  test('expires locally before sending a request', async () => {
    await expect(
      pollDeviceToken({
        definition,
        authorization: { ...authorization(), expiresAt: Date.now() - 1 },
        runtime: fakeRuntime({
          fetch: async () => {
            throw new Error('unexpected HTTP')
          },
        }),
      }),
    ).rejects.toMatchObject({ code: 'expired_token' })
  })

  test('does not poll again after expiry during sleep', async () => {
    vi.useFakeTimers()
    const auth = authorization()
    let requests = 0
    await expect(
      pollDeviceToken({
        definition,
        authorization: auth,
        runtime: fakeRuntime({
          fetch: async () => {
            requests++
            return json({ error: 'authorization_pending' }, 400)
          },
        }),
        sleep: async () => {
          vi.setSystemTime(auth.expiresAt)
        },
      }),
    ).rejects.toMatchObject({ code: 'expired_token' })
    expect(requests).toBe(1)
  })

  test('stops polling when the signal aborts during injected sleep', async () => {
    const controller = new AbortController()
    let requests = 0
    const polling = pollDeviceToken({
      definition,
      authorization: authorization(),
      signal: controller.signal,
      runtime: fakeRuntime({
        fetch: async () => {
          requests++
          return json({ error: 'authorization_pending' }, 400)
        },
      }),
      sleep: async () => {
        controller.abort()
        await new Promise(() => {})
      },
    })
    await expect(polling).rejects.toMatchObject({ name: 'AbortError' })
    expect(requests).toBe(1)
  })

  test('stops polling when the signal aborts during default sleep', async () => {
    const controller = new AbortController()
    const polling = pollDeviceToken({
      definition,
      authorization: authorization(),
      signal: controller.signal,
      runtime: fakeRuntime({
        fetch: async () => {
          setTimeout(() => controller.abort(), 0)
          return json({ error: 'authorization_pending' }, 400)
        },
      }),
    })
    await expect(polling).rejects.toMatchObject({ name: 'AbortError' })
  })

  test('does not request a token with an already aborted signal', async () => {
    const signal = AbortSignal.abort()
    await expect(
      pollDeviceToken({
        definition,
        authorization: authorization(),
        signal,
        runtime: fakeRuntime({
          fetch: async () => {
            throw new Error('unexpected HTTP')
          },
        }),
      }),
    ).rejects.toMatchObject({ name: 'AbortError' })
  })

  test('validates the token response', async () => {
    await expect(
      pollDeviceToken({
        definition,
        authorization: authorization(),
        runtime: fakeRuntime({ fetch: async () => json({ token_type: 'Bearer' }) }),
      }),
    ).rejects.toThrow(/access_token/)
  })

  test('propagates other OAuth errors without retrying', async () => {
    await expect(
      pollDeviceToken({
        definition,
        authorization: authorization(),
        runtime: fakeRuntime({ fetch: async () => json({ error: 'invalid_client' }, 401) }),
      }),
    ).rejects.toBeInstanceOf(OAuthTokenError)
  })
})

test('refreshToken in native mode sends no client_secret', async () => {
  const result = await refreshToken({
    definition,
    refreshToken: 'RT',
    runtime: fakeRuntime({
      fetch: async (url, init) => {
        expect(String(url)).toBe('https://provider.test/token')
        expect(Object.fromEntries(new URLSearchParams(String(init?.body)))).toEqual({
          grant_type: 'refresh_token',
          refresh_token: 'RT',
          client_id: 'cid',
        })
        return json(tokens)
      },
    }),
  })
  expect(result).toEqual(tokens)
})
