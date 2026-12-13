import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { repairVendoredCrates } from './repairVendoredCrates.ts'

vi.mock('node:fs', { spy: true })
const actualFS = await vi.importActual<typeof fs>('node:fs')

const hash = (value: string) => createHash('sha256').update(value).digest('hex')
function linkDirectory(target: string, link: string): void {
  symlinkSync(
    process.platform === 'win32' ? resolve(dirname(link), target) : target,
    link,
    process.platform === 'win32' ? 'junction' : 'dir',
  )
}

const crateName = 'libcrux-intrinsics-0.0.11'

const nativeProcess = process

describe.each([...new Set([process.platform, 'win32'])])(
  'repairVendoredCrates (%s)',
  (platform) => {
    let root: string
    let crates: string
    let entry: string
    let target: string

    beforeEach(() => {
      vi.stubGlobal(
        'process',
        new Proxy(nativeProcess, {
          get(target, key) {
            return key === 'platform' ? platform : Reflect.get(target, key)
          },
        }),
      )
      vi.mocked(fs.renameSync).mockImplementation(actualFS.renameSync)
      vi.mocked(fs.cpSync).mockImplementation(actualFS.cpSync)
      root = mkdtempSync(join(tmpdir(), 'vendored-crates-'))
      crates = join(root, '.pnpm/crates/crates-io')
      entry = join(crates, crateName)
      target = join(root, 'store/crate')
    })

    afterEach(() => {
      vi.restoreAllMocks()
      vi.unstubAllGlobals()
      rmSync(root, { recursive: true, force: true })
    })

    function fixture(options: { nested?: boolean; content?: string; linked?: boolean } = {}) {
      const prefix = options.nested ? 'docs/' : ''
      const files = {
        [`${prefix}README.md`]: hash('lost'),
        [`${prefix}Readme.md`]: hash('survivor'),
        'Cargo.toml': hash('manifest'),
        'missing.txt': hash('missing'),
      }
      const checksum = { files, package: hash('package'), extra: 'preserved' }
      const directory = options.linked === false ? entry : target
      mkdirSync(join(directory, prefix), { recursive: true })
      writeFileSync(join(directory, `${prefix}README.md`), options.content ?? 'survivor')
      writeFileSync(join(directory, 'Cargo.toml'), 'manifest')
      writeFileSync(join(directory, '.cargo-checksum.json'), JSON.stringify(checksum))
      if (options.linked !== false) {
        mkdirSync(crates, { recursive: true })
        linkDirectory(target, entry)
      }
      return { checksum, prefix }
    }

    it('copies a symlink and keeps the store byte-identical, preserving unrelated checksums', () => {
      const { checksum } = fixture()
      const before = readdirSync(target).map((name) => [name, readFileSync(join(target, name))])
      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(lstatSync(entry).isSymbolicLink()).toBe(true)
      expect(isAbsolute(readlinkSync(entry))).toBe(process.platform === 'win32')
      expect(dirname(realpathSync(entry))).toBe(realpathSync(crates))
      expect(lstatSync(realpathSync(entry)).isDirectory()).toBe(true)
      expect(JSON.parse(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8'))).toEqual({
        ...checksum,
        files: {
          'README.md': hash('survivor'),
          'Cargo.toml': hash('manifest'),
          'missing.txt': hash('missing'),
        },
      })
      expect(readFileSync(join(entry, 'README.md'), 'utf8')).toBe('survivor')
      expect(readdirSync(target).map((name) => [name, readFileSync(join(target, name))])).toEqual(
        before,
      )
    })

    function publishedCopy() {
      const checksum = {
        ...JSON.parse(readFileSync(join(target, '.cargo-checksum.json'), 'utf8')),
        files: {
          'Cargo.toml': hash('manifest'),
          'missing.txt': hash('missing'),
          'README.md': hash('survivor'),
        },
      }
      const content = `${JSON.stringify(checksum)}\n`
      const name = `.${crateName}.repaired-${hash(content).slice(0, 16)}`
      const directory = join(crates, name)
      fs.cpSync(target, directory, { recursive: true })
      writeFileSync(join(directory, '.cargo-checksum.json'), content)
      return { name, directory }
    }

    it('repairs a linked crate when copy rejects links as non-directories', () => {
      fixture()
      const before = readFileSync(join(target, '.cargo-checksum.json'))
      vi.spyOn(fs, 'cpSync').mockImplementation((source, destination, options) => {
        if (!actualFS.lstatSync(source).isDirectory()) {
          throw new Error(`Cannot overwrite directory ${destination} with non-directory ${source}`)
        }
        actualFS.cpSync(source, destination, options)
      })

      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(readFileSync(join(entry, 'README.md'), 'utf8')).toBe('survivor')
      const checksum = JSON.parse(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8'))
      expect(checksum.files['README.md']).toBe(hash('survivor'))
      expect(Object.keys(checksum.files)).not.toContain('Readme.md')
      expect(readFileSync(join(target, '.cargo-checksum.json'))).toEqual(before)
      expect(readdirSync(crates).sort()).toEqual([
        `.${crateName}.repaired-${hash(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8')).slice(0, 16)}`,
        crateName,
      ])
    })

    it('reuses an existing content-addressed copy without changing it', () => {
      fixture()
      const { name, directory } = publishedCopy()
      const before = readdirSync(directory).map((child) => [
        child,
        readFileSync(join(directory, child)),
        lstatSync(join(directory, child)).mtimeMs,
      ])

      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(resolve(crates, readlinkSync(entry))).toBe(join(crates, name))
      expect(readdirSync(crates).sort()).toEqual([name.split(/[\\/]/).at(-1), crateName].sort())
      expect(
        readdirSync(directory).map((child) => [
          child,
          readFileSync(join(directory, child)),
          lstatSync(join(directory, child)).mtimeMs,
        ]),
      ).toEqual(before)
    })

    it('keeps the original link and an existing published copy when link publication fails', () => {
      fixture()
      const { name, directory } = publishedCopy()
      const before = readdirSync(directory).map((child) => [
        child,
        readFileSync(join(directory, child)),
      ])
      const original = readlinkSync(entry)
      const rename = actualFS.renameSync
      vi.spyOn(fs, 'renameSync').mockImplementation((source, destination) => {
        if (destination !== entry || !String(source).endsWith('.link'))
          return rename(source, destination)
        if (process.platform !== 'win32') expect(readlinkSync(entry)).toBe(original)
        expect(lstatSync(source).isSymbolicLink()).toBe(true)
        expect(resolve(crates, readlinkSync(source))).toBe(join(crates, name))
        throw new Error('publication refused')
      })

      expect(() => repairVendoredCrates(root)).toThrow('publication refused')
      expect(readlinkSync(entry)).toBe(original)
      expect(readdirSync(crates).sort()).toEqual([name.split(/[\\/]/).at(-1), crateName].sort())
      expect(
        readdirSync(directory).map((child) => [child, readFileSync(join(directory, child))]),
      ).toEqual(before)
    })

    it('reuses the same published copy after pnpm relinks without leaving temporary entries', () => {
      fixture()
      repairVendoredCrates(root)
      const previous = realpathSync(entry)
      const name = readlinkSync(entry)
      const content = readFileSync(join(entry, '.cargo-checksum.json'), 'utf8')
      expect(resolve(crates, name)).toBe(
        join(crates, `.${crateName}.repaired-${hash(content).slice(0, 16)}`),
      )
      unlinkSync(entry)
      linkDirectory(target, entry)

      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(lstatSync(entry).isSymbolicLink()).toBe(true)
      expect(realpathSync(entry)).toBe(previous)
      expect(readdirSync(crates).sort()).toEqual([name.split(/[\\/]/).at(-1), crateName].sort())
      expect(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8')).toBe(content)
    })

    it('publishes a valid link if another repair finishes after this run reads the checksum', () => {
      fixture()
      const { name, directory } = publishedCopy()
      const copy = actualFS.cpSync
      vi.spyOn(fs, 'cpSync').mockImplementationOnce((source, destination, options) => {
        unlinkSync(entry)
        linkDirectory(name, entry)
        copy(source, destination, options)
      })

      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(resolve(crates, readlinkSync(entry))).toBe(join(crates, name))
      expect(realpathSync(entry)).toBe(realpathSync(directory))
      expect(readdirSync(crates).sort()).toEqual([name.split(/[\\/]/).at(-1), crateName].sort())
      expect(readFileSync(join(entry, 'README.md'), 'utf8')).toBe('survivor')
    })

    it('preserves the exact spelling when Readme.md survives', () => {
      fixture({ linked: false })
      renameSync(join(entry, 'README.md'), join(entry, 'Readme.md'))
      expect(repairVendoredCrates(root)).toEqual([crateName])
      const checksum = JSON.parse(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8'))
      expect(checksum.files['Readme.md']).toBe(hash('survivor'))
      expect(Object.keys(checksum.files)).not.toContain('README.md')
    })

    it('repairs a nested clash in a real directory', () => {
      fixture({ nested: true, linked: false })
      expect(repairVendoredCrates(root)).toEqual([crateName])
      const checksum = JSON.parse(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8'))
      expect(checksum.files['docs/README.md']).toBe(hash('survivor'))
      expect(Object.keys(checksum.files)).not.toContain('docs/Readme.md')
    })

    it('ignores an incomplete hidden staged copy while repairing the real crate', () => {
      fixture()
      const staged = mkdtempSync(join(crates, `.${crateName}.repair-`))
      writeFileSync(join(staged, 'README.md'), 'partial copy')

      expect(repairVendoredCrates(root)).toEqual([crateName])
      expect(lstatSync(entry).isSymbolicLink()).toBe(true)
      const checksum = JSON.parse(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8'))
      expect(checksum.files['README.md']).toBe(hash('survivor'))
      expect(Object.keys(checksum.files)).not.toContain('Readme.md')
      expect(readFileSync(join(staged, 'README.md'), 'utf8')).toBe('partial copy')
    })

    it('leaves a hidden crate directory with a clash unchanged and unreported', () => {
      fixture({ linked: false })
      const ignored = join(crates, `.ignored_${crateName}-123-0`)
      renameSync(entry, ignored)
      const before = readdirSync(ignored).map((name) => [name, readFileSync(join(ignored, name))])

      expect(repairVendoredCrates(root)).toEqual([])
      expect(readdirSync(ignored).map((name) => [name, readFileSync(join(ignored, name))])).toEqual(
        before,
      )
    })

    it('rejects unknown content before changing a symlink, checksum, or sibling entries', () => {
      fixture({ content: 'corrupt' })
      const checksum = readFileSync(join(target, '.cargo-checksum.json'))
      const link = readlinkSync(entry)
      expect(() => repairVendoredCrates(root)).toThrow(/libcrux-intrinsics-0\.0\.11.*README\.md/)
      expect(readlinkSync(entry)).toBe(link)
      expect(readFileSync(join(target, '.cargo-checksum.json'))).toEqual(checksum)
      expect(readFileSync(join(target, 'README.md'), 'utf8')).toBe('corrupt')
      expect(readdirSync(crates)).toEqual([crateName])
    })

    it('leaves missing files without a case variant and ordinary crates alone', () => {
      mkdirSync(entry, { recursive: true })
      const checksum = JSON.stringify({ files: { 'missing.txt': hash('missing') }, package: null })
      writeFileSync(join(entry, '.cargo-checksum.json'), checksum)
      expect(repairVendoredCrates(root)).toEqual([])
      expect(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8')).toBe(checksum)
    })

    it('does not repair a case variant in a differently named directory', () => {
      mkdirSync(join(entry, 'Docs'), { recursive: true })
      writeFileSync(join(entry, 'Docs/Readme.md'), 'survivor')
      const checksum = JSON.stringify({
        files: { 'docs/README.md': hash('survivor') },
        package: null,
      })
      writeFileSync(join(entry, '.cargo-checksum.json'), checksum)
      expect(repairVendoredCrates(root)).toEqual([])
      expect(readFileSync(join(entry, '.cargo-checksum.json'), 'utf8')).toBe(checksum)
    })

    it('does not validate hashes or detach symlinks for crates without clashes', () => {
      fixture()
      const checksum = JSON.stringify({ files: { 'README.md': hash('different') }, package: null })
      writeFileSync(join(target, '.cargo-checksum.json'), checksum)
      expect(repairVendoredCrates(root)).toEqual([])
      expect(readlinkSync(entry)).toBe(target)
      expect(readFileSync(join(target, '.cargo-checksum.json'), 'utf8')).toBe(checksum)
    })

    it('does nothing on a second run', () => {
      fixture()
      repairVendoredCrates(root)
      const before = lstatSync(join(entry, '.cargo-checksum.json'))
      const checksum = readFileSync(join(entry, '.cargo-checksum.json'))
      expect(repairVendoredCrates(root)).toEqual([])
      expect(lstatSync(join(entry, '.cargo-checksum.json')).mtimeMs).toBe(before.mtimeMs)
      expect(readFileSync(join(entry, '.cargo-checksum.json'))).toEqual(checksum)
    })

    it('returns no repairs without a crates directory', () => {
      expect(repairVendoredCrates(root)).toEqual([])
      expect(readdirSync(root)).toEqual([])
    })
  },
)
