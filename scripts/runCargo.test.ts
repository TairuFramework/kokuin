import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'

import { cargoTargetDirectory, runCargo } from './runCargo.ts'

vi.mock('node:child_process', () => ({ execFileSync: vi.fn() }))
let root: string

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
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

it.each([
  { name: 'Cargo configuration', override: undefined, expected: 'configured' },
  { name: 'CARGO_TARGET_DIR', override: 'overridden', expected: 'overridden' },
])('resolves the target directory Cargo builds into from $name', async ({ override, expected }) => {
  const { execFileSync: execute } =
    await vi.importActual<typeof import('node:child_process')>('node:child_process')
  vi.mocked(execFileSync).mockImplementation(execute)
  vi.stubEnv('CARGO_TARGET_DIR', override)
  root = realpathSync(mkdtempSync(join(tmpdir(), 'kokuin-cargo-')))
  mkdirSync(join(root, '.pnpm'))
  symlinkSync(join(import.meta.dirname, '../.pnpm/rust'), join(root, '.pnpm/rust'), 'junction')
  mkdirSync(join(root, '.cargo'))
  writeFileSync(join(root, '.cargo/config.toml'), '[build]\ntarget-dir = "configured"\n')
  mkdirSync(join(root, 'src'))
  writeFileSync(join(root, 'src/lib.rs'), '')
  writeFileSync(join(root, 'Cargo.toml'), '[package]\nname = "probe"\nversion = "0.0.0"\n')

  expect(cargoTargetDirectory(root)).toBe(join(root, expected))
})
