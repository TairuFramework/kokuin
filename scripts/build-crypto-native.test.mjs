import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { cargoBuildArgs } from './build-crypto-native.mjs'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

test('cargo build args cover every mobile crate for the target', () => {
  assert.deepEqual(cargoBuildArgs('aarch64-apple-ios'), [
    'exec',
    'cargo',
    'build',
    '-p',
    'kokuin-crypto-ffi',
    '-p',
    'kokuin-token',
    '-p',
    'kokuin-controller',
    '-p',
    'kokuin-capability',
    '--release',
    '--locked',
    '--offline',
    '--target',
    'aarch64-apple-ios',
  ])
})

test('every workspace crate built for mobile is passed to cargo', () => {
  const manifest = readFileSync(join(root, 'Cargo.toml'), 'utf8')
  const members = manifest
    .match(/members\s*=\s*\[([^\]]*)\]/)[1]
    .match(/"crates\/([^"]+)"/g)
    .map((entry) => entry.slice('"crates/'.length, -1))
  const skipped = ['kokuin-crypto', 'kokuin-crypto-napi']
  const args = cargoBuildArgs('aarch64-apple-ios')
  const built = args.filter((_, index) => args[index - 1] === '-p')
  for (const member of members.filter((name) => !skipped.includes(name))) {
    assert.ok(built.includes(member), `${member} missing from cargo build args`)
  }
})
