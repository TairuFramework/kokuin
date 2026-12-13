import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { repairVendoredCrates } from './repairVendoredCrates.ts'
import { rustToolchainEnv } from './runCargo.ts'

export function buildCryptoNapi(root: string): void {
  const packageRoot = join(root, 'packages/crypto-napi')
  const require = createRequire(join(packageRoot, 'package.json'))
  const cli = join(dirname(require.resolve('@napi-rs/cli/package.json')), 'dist/cli.js')
  const env = rustToolchainEnv(root)
  repairVendoredCrates(root)
  execFileSync(
    process.execPath,
    [
      cli,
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
    ],
    { cwd: packageRoot, env, stdio: 'inherit' },
  )
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildCryptoNapi(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
}
