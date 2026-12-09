import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { afterAll, beforeAll, expect, test } from 'vitest'

const temporary = mkdtempSync(`${tmpdir()}/ledger-dispatcher-`)
const executable = resolve(temporary, 'dispatcher')
const firmware = resolve(import.meta.dirname, '../../../apps/ledger/src')
const harness = resolve(import.meta.dirname, 'firmware')

beforeAll(() => {
  execFileSync('cc', ['-std=c11', '-Wall', '-Wextra', '-Werror', '-I', harness, '-I', firmware,
    resolve(firmware, 'dispatcher.c'), resolve(harness, 'dispatcher.c'), '-o', executable])
})

afterAll(() => rmSync(temporary, { recursive: true, force: true }))

test.each(['export', 'sign'])('pending %s review refuses every instruction without context mutation', (review) => {
  for (const ins of [1, 2, 3, 4, 5, 255]) {
    expect(execFileSync(executable, [String(ins), review], { encoding: 'utf8' }).trim()).toBe('27013 1')
  }
})
