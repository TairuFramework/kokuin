import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, expect, test, vi } from 'vitest'

import { checkGolden } from '../src/golden.js'

let directory: string

afterEach(() => {
  vi.unstubAllEnvs()
  if (directory) rmSync(directory, { recursive: true, force: true })
})

test('regenerates byte-stable golden JSON matching repository Biome formatting', () => {
  directory = mkdtempSync(join(tmpdir(), 'kokuin-golden-'))
  const path = join(directory, 'golden.json')
  const cases = [{ name: 'arrays', input: { keys: [1, 2] }, expected: [3, 4] }]
  vi.stubEnv('UPDATE_GOLDEN', '1')
  checkGolden(path, cases)
  const content = readFileSync(path, 'utf8')
  const require = createRequire(new URL('../../../package.json', import.meta.url))
  const biome = createRequire(require.resolve('@kigu/dev/biome.json')).resolve(
    '@biomejs/biome/bin/biome',
  )
  const formatted = execFileSync(process.execPath, [biome, 'format', '--stdin-file-path', path], {
    cwd: fileURLToPath(new URL('../../../', import.meta.url)),
    input: content,
    encoding: 'utf8',
  })
  expect(content).toBe(formatted)
  expect(JSON.parse(content)).toEqual({ version: 1, cases })
  checkGolden(path, cases)
  expect(readFileSync(path, 'utf8')).toBe(content)
})

test('refuses a golden file without cases', () => {
  directory = mkdtempSync(join(tmpdir(), 'kokuin-golden-'))
  const path = join(directory, 'golden.json')
  for (const content of [{ version: 1 }, { version: 1, cases: [{ input: 1, expected: 2 }] }]) {
    writeFileSync(path, JSON.stringify(content))
    expect(() => checkGolden(path, [])).toThrow('Golden file is malformed')
  }
})
