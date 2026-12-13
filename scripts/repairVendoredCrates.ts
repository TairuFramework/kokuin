import { createHash } from 'node:crypto'
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, posix } from 'node:path'
import { fileURLToPath } from 'node:url'

type CargoChecksum = { files: Record<string, string>; package: string | null }

export function repairVendoredCrates(root: string): Array<string> {
  const crates = join(root, '.pnpm/crates/crates-io')
  if (!existsSync(crates)) return []
  const repaired: Array<string> = []
  for (const name of readdirSync(crates)) {
    if (name.startsWith('.')) continue
    const entry = join(crates, name)
    const checksumPath = join(entry, '.cargo-checksum.json')
    const checksum = JSON.parse(readFileSync(checksumPath, 'utf8')) as CargoChecksum
    const actual = new Map<string, Array<string>>()
    const exact = new Set<string>()
    function list(directory: string): void {
      for (const child of readdirSync(join(entry, directory), { withFileTypes: true })) {
        const path = directory === '' ? child.name : `${directory}/${child.name}`
        if (child.isDirectory()) {
          list(path)
        } else {
          exact.add(path)
          const key = `${posix.dirname(path)}/${posix.basename(path).toLowerCase()}`
          const group = actual.get(key) ?? []
          group.push(path)
          actual.set(key, group)
        }
      }
    }
    list('')
    const groups = new Map<string, Array<string>>()
    for (const path of Object.keys(checksum.files)) {
      const key = `${posix.dirname(path)}/${posix.basename(path).toLowerCase()}`
      const group = groups.get(key) ?? []
      group.push(path)
      groups.set(key, group)
    }
    let changed = false
    for (const [key, listed] of groups) {
      const present = actual.get(key)
      if (!present || listed.every((path) => exact.has(path))) continue
      const hashes = new Set(listed.map((path) => checksum.files[path]))
      const matches = present.map((path) => {
        const hash = createHash('sha256')
          .update(readFileSync(join(entry, path)))
          .digest('hex')
        if (!hashes.has(hash)) {
          throw new Error(`${name}: checksum does not match any case variant of ${path}`)
        }
        return { path, hash }
      })
      for (const path of listed) delete checksum.files[path]
      for (const { path, hash } of matches) checksum.files[path] = hash
      changed = true
    }
    if (!changed) continue

    const prefix = `.${name}.repair-`
    const temporary = mkdtempSync(join(crates, prefix))
    const temporaryLink = `${temporary}.link`
    const previousLink = join(temporary, 'previous')
    try {
      const content = `${JSON.stringify(checksum)}\n`
      if (lstatSync(entry).isSymbolicLink()) {
        cpSync(realpathSync(entry), temporary, { recursive: true, dereference: true })
        writeFileSync(join(temporary, '.cargo-checksum.json'), content)
        const digest = createHash('sha256').update(content).digest('hex').slice(0, 16)
        const publishedName = `.${name}.repaired-${digest}`
        const published = join(crates, publishedName)
        try {
          if (!existsSync(published)) renameSync(temporary, published)
        } catch (error) {
          if (
            typeof error !== 'object' ||
            error === null ||
            !('code' in error) ||
            !existsSync(published) ||
            !['ENOTEMPTY', 'EEXIST', 'EPERM', 'EACCES'].includes(String(error.code))
          ) {
            throw error
          }
        }
        symlinkSync(
          process.platform === 'win32' ? join(crates, publishedName) : publishedName,
          temporaryLink,
          process.platform === 'win32' ? 'junction' : 'dir',
        )
        if (process.platform === 'win32') {
          mkdirSync(temporary, { recursive: true })
          renameSync(entry, previousLink)
          try {
            renameSync(temporaryLink, entry)
          } catch (error) {
            renameSync(previousLink, entry)
            throw error
          }
        } else {
          renameSync(temporaryLink, entry)
        }
      } else {
        const stagedChecksum = join(temporary, '.cargo-checksum.json')
        writeFileSync(stagedChecksum, content)
        renameSync(stagedChecksum, checksumPath)
      }
    } finally {
      if (existsSync(temporaryLink)) unlinkSync(temporaryLink)
      if (existsSync(previousLink) && lstatSync(previousLink).isSymbolicLink()) {
        unlinkSync(previousLink)
      }
      rmSync(temporary, { recursive: true, force: true })
    }
    repaired.push(name)
  }
  return repaired
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  repairVendoredCrates(process.cwd())
}
