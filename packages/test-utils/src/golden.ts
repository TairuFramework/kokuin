import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { findCodedErrors } from '@sozai/error'

export type GoldenCase = { name: string; input: unknown; expected: unknown }

export function writeGoldenJSON(path: string | URL, value: unknown): void {
  const require = createRequire(new URL('../../../package.json', import.meta.url))
  const biome = createRequire(require.resolve('@kigu/dev/biome.json')).resolve(
    '@biomejs/biome/bin/biome',
  )
  const filename = typeof path === 'string' ? path : fileURLToPath(path)
  const input = JSON.stringify(value, null, 2)
  const content = execFileSync(process.execPath, [biome, 'format', '--stdin-file-path', filename], {
    cwd: fileURLToPath(new URL('../../../', import.meta.url)),
    input,
    encoding: 'utf8',
    maxBuffer: Math.max(16 * 1024 * 1024, Buffer.byteLength(input) * 2),
  })
  mkdirSync(dirname(filename), { recursive: true })
  writeFileSync(filename, content)
}

export function checkGolden(path: string, cases: Array<GoldenCase>): void {
  assert.equal(new Set(cases.map(({ name }) => name)).size, cases.length, 'Duplicate case names')
  if (process.env.UPDATE_GOLDEN === '1') {
    writeGoldenJSON(path, { version: 1, cases })
    return
  }
  const golden = JSON.parse(readFileSync(path, 'utf8')) as {
    version: number
    cases: Array<GoldenCase>
  }
  assert.equal(golden.version, 1, 'Unsupported golden version')
  assert.deepEqual(
    golden.cases.map(({ name }) => name).sort(),
    cases.map(({ name }) => name).sort(),
    'Golden case names differ',
  )
  const saved = new Map(golden.cases.map((entry) => [entry.name, entry]))
  for (const entry of cases) {
    assert.deepEqual(entry, saved.get(entry.name), `Golden case: ${entry.name}`)
  }
}

export type GoldenError = { reason: string; message: string } | { error: string; message: string }

export function goldenError(error: unknown): GoldenError {
  if (!(error instanceof Error)) throw error
  const coded = findCodedErrors(error).find((item) => item.error === error)
  return coded
    ? { reason: coded.reason, message: error.message }
    : { error: error.name, message: error.message }
}
