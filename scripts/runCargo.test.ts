import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'

import { runCargo } from './runCargo.ts'

vi.mock('node:child_process', () => ({ execFileSync: vi.fn() }))
let root: string

afterEach(() => {
  vi.restoreAllMocks()
  if (root) rmSync(root, { recursive: true, force: true })
})

it('repairs immediately before pinned Cargo, preserving arguments, output and toolchain environment', () => {
  root = mkdtempSync(join(tmpdir(), 'kokuin-cargo-'))
  const crate = join(root, '.pnpm/crates/crates-io/libcrux-intrinsics-0.0.11')
  mkdirSync(crate, { recursive: true })
  const digest = createHash('sha256').update('survivor').digest('hex')
  writeFileSync(join(crate, 'Readme.md'), 'survivor')
  writeFileSync(
    join(crate, '.cargo-checksum.json'),
    JSON.stringify({
      files: { 'README.md': 'lost', 'Readme.md': digest },
      package: null,
    }),
  )
  vi.mocked(execFileSync).mockImplementation((command, args, options) => {
    expect(command).toBe(
      join(root, '.pnpm/rust/bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo'),
    )
    expect(args).toEqual(['build', '--locked', '--offline'])
    expect(options).toMatchObject({ cwd: root, encoding: 'utf8', env: { CUSTOM_LINKER: 'linker' } })
    expect(options?.env?.PATH?.split(delimiter)[0]).toBe(join(root, '.pnpm/rust/bin'))
    expect(JSON.parse(readFileSync(join(crate, '.cargo-checksum.json'), 'utf8')).files).toEqual({
      'Readme.md': digest,
    })
    return 'cargo output'
  })
  expect(
    runCargo({
      root,
      args: ['build', '--locked', '--offline'],
      options: { encoding: 'utf8', env: { CUSTOM_LINKER: 'linker' } },
    }),
  ).toBe('cargo output')
  expect(execFileSync).toHaveBeenCalledTimes(1)
})

it('propagates Cargo failure', () => {
  root = mkdtempSync(join(tmpdir(), 'kokuin-cargo-'))
  vi.mocked(execFileSync).mockImplementation(() => {
    throw new Error('cargo failed')
  })
  expect(() => runCargo({ root, args: ['test'] })).toThrow('cargo failed')
})
