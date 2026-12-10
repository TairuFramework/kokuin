import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'

const temporary = mkdtempSync(`${tmpdir()}/ledger-dispatcher-`)
const executable = resolve(temporary, 'dispatcher')
const accumulation = resolve(temporary, 'accumulation')
const firmware = resolve(import.meta.dirname, '../../../apps/ledger/src')
const harness = resolve(import.meta.dirname, 'firmware')

beforeAll(() => {
  execFileSync('cc', [
    '-std=c11',
    '-Wall',
    '-Wextra',
    '-Werror',
    '-I',
    harness,
    '-I',
    firmware,
    resolve(firmware, 'dispatcher.c'),
    resolve(harness, 'dispatcher.c'),
    '-o',
    executable,
  ])
  execFileSync('cc', [
    '-std=c11',
    '-Wall',
    '-Wextra',
    '-Werror',
    '-I',
    harness,
    '-I',
    firmware,
    '-I',
    resolve(firmware, 'ui'),
    ...['dispatcher.c', 'get_public_key.c', 'sign_message.c', 'export_ka_seed.c', 'crypto.c'].map(
      (file) => resolve(firmware, file),
    ),
    resolve(harness, 'accumulation.c'),
    '-o',
    accumulation,
  ])
})

afterAll(() => rmSync(temporary, { recursive: true, force: true }))

test.each(['export', 'sign'])(
  'pending %s review refuses every instruction without context mutation',
  (review) => {
    for (const ins of [1, 2, 3, 4, 5, 255]) {
      expect(execFileSync(executable, [String(ins), review], { encoding: 'utf8' }).trim()).toBe(
        '27013 1',
      )
    }
  },
)

test.each([2, 4, 5, 255])(
  'accumulation refuses instruction %i and signs only the original authority path',
  (ins) => {
    expect(execFileSync(accumulation, [String(ins)], { encoding: 'utf8' }).trim()).toBe(
      '27013 1 1 1 36864',
    )
  },
)

test.each(['public', 'partial', 'first', 'export', 'p2'])(
  'invalid %s handler input preserves the full signing context',
  (handler) => {
    expect(execFileSync(accumulation, [handler], { encoding: 'utf8' }).trim()).toBe(
      '27264 1 1 1 36864',
    )
  },
)

test('sign approval refuses an agreement path before deriving or signing', () => {
  expect(execFileSync(accumulation, ['approval'], { encoding: 'utf8' }).trim()).toBe('0 0')
})

test('oversized continuation preserves the full signing context', () => {
  expect(execFileSync(accumulation, ['overflow'], { encoding: 'utf8' }).trim()).toBe('27264 1')
})

test('version query preserves accumulation and its signing path', () => {
  expect(execFileSync(accumulation, ['1'], { encoding: 'utf8' }).trim()).toBe('36864 1 1 1 36864')
})

test('a fresh first chunk replaces abandoned accumulation and signs only the new request', () => {
  expect(execFileSync(accumulation, ['recovery'], { encoding: 'utf8' }).trim()).toBe('1 1 1 1 1')
})

test.each(['restart-invalid', 'restart-p2', 'restart-truncated'])(
  'rejected %s preserves accumulation and signs only the original request',
  (scenario) => {
    expect(execFileSync(accumulation, [scenario], { encoding: 'utf8' }).trim()).toBe(
      '27264 1 1 1 36864',
    )
  },
)

test.each(['cla', 'p1'])(
  'accumulation refuses invalid %s without changing the request',
  (scenario) => {
    expect(execFileSync(accumulation, [scenario], { encoding: 'utf8' }).trim()).toBe(
      '27013 1 1 1 36864',
    )
  },
)
