import { createSignatureAlgorithms, SIGNATURE_ALGORITHM_DESCRIPTORS } from '@kokuin/crypto'
import { TEST_BLAKE3_DESCRIPTOR, testBlake3Sign, testBlake3Verify } from '@kokuin/test-utils'
import { blake3 } from '@noble/hashes/blake3.js'
import { trace } from '@opentelemetry/api'
import { InMemorySpanExporter, SimpleSpanProcessor, TracerProvider } from '@opentelemetry/sdk-trace'
import { fromUTF, toB64U } from '@sozai/codec'
import { b64uFromJSON } from '@sozai/json'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'

import { randomIdentity } from '../src/identity.js'
import { verifyToken } from '../src/token.js'

let exporter: InMemorySpanExporter
let provider: TracerProvider

beforeAll(() => {
  exporter = new InMemorySpanExporter()
  provider = new TracerProvider({ spanProcessors: [new SimpleSpanProcessor({ exporter })] })
  trace.setGlobalTracerProvider(provider)
})
beforeEach(() => {
  exporter.reset()
})
afterAll(async () => {
  await provider.shutdown()
  trace.disable()
})

test('token sign + verify emit kokuin-prefixed spans with auth attrs', async () => {
  const identity = randomIdentity()
  const signed = await identity.signToken({ payload: { aud: 'someone' } })
  await verifyToken({ payloadType: 'mutation', token: signed })

  await provider.forceFlush()
  const spans = exporter.getFinishedSpans()
  const names = spans.map((s) => s.name)

  expect(names).toContain('kokuin.token.sign')
  expect(names).toContain('kokuin.token.verify')

  const signSpan = spans.find((s) => s.name === 'kokuin.token.sign')
  expect(signSpan?.attributes['kokuin.auth.did']).toBe(identity.id)
  expect(signSpan?.attributes['kokuin.auth.algorithm']).toBe('EdDSA')

  const verifySpan = spans.find((s) => s.name === 'kokuin.token.verify')
  expect(verifySpan?.attributes['kokuin.auth.did']).toBe(identity.id)
})

test('verification spans include auth attributes for registry-only algorithms', async () => {
  const algorithms = createSignatureAlgorithms([
    ...SIGNATURE_ALGORITHM_DESCRIPTORS,
    TEST_BLAKE3_DESCRIPTOR,
  ])
  const seed = fromUTF('span seed')
  const publicKey = blake3(seed, { dkLen: 48 })
  const iss = 'did:registry:span'
  const data = `${b64uFromJSON({ typ: 'JWT', alg: 'X-TEST-BLAKE3' })}.${b64uFromJSON({ iss })}`
  const token = `${data}.${toB64U(testBlake3Sign({ seed, message: fromUTF(data) }))}`
  await verifyToken({
    payloadType: 'mutation',
    token,
    algorithms,
    methods: [
      {
        method: 'registry',
        async resolve() {
          return { alg: 'X-TEST-BLAKE3', publicKey }
        },
      },
    ],
    verifiers: { 'X-TEST-BLAKE3': testBlake3Verify },
  })
  await provider.forceFlush()
  const span = exporter.getFinishedSpans().find((entry) => entry.name === 'kokuin.token.verify')
  expect(span?.attributes['kokuin.auth.did']).toBe(iss)
  expect(span?.attributes['kokuin.auth.algorithm']).toBe('X-TEST-BLAKE3')
})
