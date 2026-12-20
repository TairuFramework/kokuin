import { type ExecFileSyncOptions, execFileSync } from 'node:child_process'
import { delimiter, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { repairVendoredCrates } from './repairVendoredCrates.ts'

export type RunCargoParams = { root: string; args: Array<string>; options?: ExecFileSyncOptions }

export type RustToolchainEnv = NodeJS.ProcessEnv & { CARGO: string; PATH: string }

export function rustToolchainEnv(
  root: string,
  overrides: NodeJS.ProcessEnv = {},
): RustToolchainEnv {
  const env = { ...process.env, ...overrides }
  const path = env.PATH ?? env.Path ?? ''
  delete env.Path
  return {
    ...env,
    PATH: `${join(root, '.pnpm/rust/bin')}${delimiter}${path}`,
    CARGO: join(root, '.pnpm/rust/bin', process.platform === 'win32' ? 'cargo.exe' : 'cargo'),
  }
}

export function runCargo({ root, args, options }: RunCargoParams) {
  const env = rustToolchainEnv(root, options?.env)
  repairVendoredCrates(root)
  return execFileSync(env.CARGO, args, { stdio: 'inherit', ...options, cwd: root, env })
}

export function cargoTargetDirectory(root: string): string {
  const metadata = runCargo({
    root,
    args: ['metadata', '--no-deps', '--offline', '--format-version', '1'],
    options: { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
  })
  return JSON.parse(metadata.toString()).target_directory
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCargo({ root: process.cwd(), args: process.argv.slice(2) })
}
