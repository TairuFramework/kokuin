import { concatBytes } from '@sozai/bytes'
import type { Runtime } from '@sozai/runtime'

import { OAuthErrors } from './error-registry.js'
import { assertSecureURL } from './secure-url.js'
import { OAuthTokenError, type RequestOptions } from './types.js'

export type FetchOAuthJSONParams = {
  runtime: Pick<Runtime, 'fetch'>
  url: string
  allowEmpty?: boolean
} & (
  | {
      method?: 'POST'
      body: string
      contentType: string
    }
  | {
      method: 'GET'
      body?: undefined
      contentType?: undefined
    }
) &
  RequestOptions

export type RequestOAuthJSONParams = FetchOAuthJSONParams & {
  headers?: Record<string, string>
}

export type OAuthJSONResponse = {
  status: number
  body: unknown
}

const DEFAULT_MAX_BYTES = 1024 * 1024
const DEFAULT_TIMEOUT_MS = 30_000

const lostRequests = new WeakSet<object>()

export function isLostRequest(error: unknown): boolean {
  return typeof error === 'object' && error !== null && lostRequests.has(error)
}

async function transport<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation()
  } catch (error) {
    if (typeof error === 'object' && error !== null) {
      lostRequests.add(error)
    }
    throw error
  }
}

export async function requestOAuthJSON(params: RequestOAuthJSONParams): Promise<OAuthJSONResponse> {
  const {
    runtime,
    url,
    method = 'POST',
    allowEmpty = true,
    body,
    contentType,
    headers,
    signal,
    maxBytes = DEFAULT_MAX_BYTES,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = params

  assertSecureURL(url)

  const timeoutSignal = AbortSignal.timeout(timeoutMs)
  const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal

  const requestHeaders = new Headers(headers)
  requestHeaders.set('accept', 'application/json')
  if (contentType != null) {
    requestHeaders.set('content-type', contentType)
  }

  const response = await transport(() =>
    runtime.fetch(url, {
      method,
      headers: Object.fromEntries(requestHeaders),
      body,
      redirect: 'error',
      signal: combinedSignal,
    }),
  )

  const text = await readCappedText(response, maxBytes)

  if (text.trim() === '') {
    if (response.ok && !allowEmpty) {
      throw new Error('OAuth response was not valid JSON')
    }
    return { status: response.status, body: undefined }
  }

  try {
    return { status: response.status, body: JSON.parse(text) as unknown }
  } catch {
    if (!response.ok) {
      return { status: response.status, body: undefined }
    }
    // biome-ignore lint/style/useErrorCause: no parsed error object to attach as cause
    throw new Error('OAuth response was not valid JSON')
  }
}

export async function fetchOAuthJSON(params: FetchOAuthJSONParams): Promise<unknown> {
  const { status, body } = await requestOAuthJSON(params)
  if (status < 200 || status > 299) {
    throw toOAuthError(status, body)
  }
  return body
}

function toOAuthError(status: number, body: unknown): OAuthTokenError {
  let code: string | undefined
  let description: string | undefined
  if (body != null && typeof body === 'object') {
    const record = body as Record<string, unknown>
    if (typeof record.error === 'string') {
      code = record.error
    }
    if (typeof record.error_description === 'string') {
      description = record.error_description
    }
  }
  return new OAuthTokenError({ status, code, description })
}

async function readCappedText(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader()
  if (reader == null) {
    const text = await transport(() => response.text())
    if (byteLength(text) > maxBytes) {
      throw OAuthErrors.create('OAUTH_RESPONSE_TOO_LARGE', {
        message: `OAuth response exceeded ${maxBytes} bytes`,
      })
    }
    return text
  }

  const chunks: Array<Uint8Array> = []
  let total = 0
  for (;;) {
    const { done, value } = await transport(() => reader.read())
    if (done) {
      break
    }
    if (value != null) {
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel()
        throw OAuthErrors.create('OAUTH_RESPONSE_TOO_LARGE', {
          message: `OAuth response exceeded ${maxBytes} bytes`,
        })
      }
      chunks.push(value)
    }
  }

  return new TextDecoder().decode(concatBytes(chunks))
}

function byteLength(text: string): number {
  return new TextEncoder().encode(text).byteLength
}
