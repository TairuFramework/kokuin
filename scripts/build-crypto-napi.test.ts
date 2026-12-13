import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'

import { buildCryptoNapi } from './build-crypto-napi.ts'

vi.mock('node:child_process', () => ({ execFileSync: vi.fn() }))
let root: string

afterEach(() => {
  vi.restoreAllMocks()
  if (root) rmSync(root, { recursive: true, force: true })
})

it('launches napi directly with repaired crates and pinned Cargo for metadata and compilation', () => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'kokuin-napi-')))
  const cliRoot = join(root, 'node_modules/@napi-rs/cli')
  mkdirSync(cliRoot, { recursive: true })
  writeFileSync(join(cliRoot, 'package.json'), '{}')
  const crate = join(root, '.pnpm/crates/crates-io/libcrux-intrinsics-0.0.11')
  mkdirSync(crate, { recursive: true })
  const digest = createHash('sha256').update('survivor').digest('hex')
  writeFileSync(join(crate, 'README.md'), 'survivor')
  writeFileSync(
    join(crate, '.cargo-checksum.json'),
    JSON.stringify({
      files: {
        'README.md': 'lost',
        'Readme.md': digest,
      },
      package: null,
    }),
  )
  vi.mocked(execFileSync).mockImplementation((command, args, options) => {
    expect(command).toBe(process.execPath)
    expect(args).toEqual([
      join(cliRoot, 'dist/cli.js'),
      'build',
      '--platform',
      '--release',
      '--no-js',
      '--manifest-path',
      join(root, 'crates/kokuin-crypto-napi/Cargo.toml'),
      '--output-dir',
      'native',
      '--',
      '--locked',
      '--offline',
    ])
    expect(options).toMatchObject({
      cwd: join(root, 'packages/crypto-napi'),
      env: {
        CARGO: join(root, '.pnpm/rust/bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo'),
      },
    })
    expect(options?.env?.PATH?.split(delimiter)[0]).toBe(join(root, '.pnpm/rust/bin'))
    expect(JSON.parse(readFileSync(join(crate, '.cargo-checksum.json'), 'utf8')).files).toEqual({
      'README.md': digest,
    })
    return Buffer.alloc(0)
  })
  buildCryptoNapi(root)
  expect(execFileSync).toHaveBeenCalledTimes(1)
})
