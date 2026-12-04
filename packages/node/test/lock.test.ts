import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'

let mockKeyring: Record<string, string>
let onBeforeRead: (() => void) | null = null

vi.mock('@napi-rs/keyring', () => {
  class MockAsyncEntry {
    account: string
    constructor(_service: string, account: string) {
      this.account = account
    }
    async getPassword() {
      onBeforeRead?.()
      onBeforeRead = null
      return mockKeyring[this.account] ?? null
    }
    async setPassword(password: string) {
      mockKeyring[this.account] = password
    }
    async deletePassword() {
      delete mockKeyring[this.account]
    }
  }
  class MockEntry {
    account: string
    constructor(_service: string, account: string) {
      this.account = account
    }
    getPassword() {
      return mockKeyring[this.account] ?? null
    }
    setPassword(password: string) {
      mockKeyring[this.account] = password
    }
    deletePassword() {
      delete mockKeyring[this.account]
    }
  }
  return {
    Entry: MockEntry,
    AsyncEntry: MockAsyncEntry,
    findCredentials: vi.fn(() => []),
    findCredentialsAsync: vi.fn(async () => []),
  }
})

const { toB64 } = await import('@sozai/codec')
const { NodeKeyStore } = await import('../src/store.js')
const { NodeKeyEntry } = await import('../src/entry.js')

let dir: string
let lockPath: string

beforeEach(async () => {
  mockKeyring = Object.create(null)
  onBeforeRead = null
  dir = await mkdtemp(join(tmpdir(), 'kokuin-lock-'))
  lockPath = join(dir, 'keystore.lock')
})

afterEach(async () => {
  await rm(dir, { recursive: true, force: true })
})

describe('NodeKeyStore lockPath', () => {
  test('provideAsync works with a lockPath set', async () => {
    const store = new NodeKeyStore({ service: 'lock-basic', lockPath })
    const key = await store.entry('user').provideAsync()
    expect(key).toHaveLength(32)
    expect(mockKeyring.user).toBe(toB64(key))
  })

  test('re-reads inside the lock and returns a peer’s key rather than clobbering it', async () => {
    const store = new NodeKeyStore({ service: 'lock-reread', lockPath })
    const peerKey = crypto.getRandomValues(new Uint8Array(32))

    onBeforeRead = () => {
      mockKeyring.user = toB64(peerKey)
    }

    const key = await store.entry('user').provideAsync()
    expect(key).toEqual(peerKey)
    expect(mockKeyring.user).toBe(toB64(peerKey))
  })

  test('concurrent provideAsync calls converge on one key', async () => {
    const store = new NodeKeyStore({ service: 'lock-concurrent', lockPath })
    const entry = store.entry('user')
    const keys = await Promise.all([
      entry.provideAsync(),
      entry.provideAsync(),
      entry.provideAsync(),
    ])
    expect(keys[1]).toEqual(keys[0])
    expect(keys[2]).toEqual(keys[0])
    expect(Object.keys(mockKeyring)).toEqual(['user'])
  })

  test('re-reads inside the lock even when #encoded carries a stale list()-time snapshot', async () => {
    const staleKey = crypto.getRandomValues(new Uint8Array(32))
    const peerKey = crypto.getRandomValues(new Uint8Array(32))
    mockKeyring.user = toB64(peerKey)

    const entry = new NodeKeyEntry({
      service: 'lock-encoded',
      keyID: 'user',
      encoded: toB64(staleKey),
      lockPath,
    })
    const key = await entry.provideAsync()

    expect(key).toEqual(peerKey)
    expect(key).not.toEqual(staleKey)
  })

  test('a lockPath does not leak a lockfile after the call', async () => {
    const store = new NodeKeyStore({ service: 'lock-cleanup', lockPath })
    await store.entry('user').provideAsync()
    const { existsSync } = await import('node:fs')
    expect(existsSync(lockPath)).toBe(false)
  })

  test('the sync provide() refuses to run under a lockPath', () => {
    const store = new NodeKeyStore({ service: 'lock-sync', lockPath })
    expect(() => store.entry('user').provide()).toThrow(/lockPath/)
    expect(() => store.provideIdentitySync('user')).toThrow(/lockPath/)
  })

  test('re-opening a service with a conflicting lockPath throws', () => {
    NodeKeyStore.open({ service: 'conflict', lockPath })
    expect(() => NodeKeyStore.open({ service: 'conflict', lockPath: `${lockPath}.other` })).toThrow(
      /lockPath/,
    )
    expect(NodeKeyStore.open({ service: 'conflict', lockPath })).toBe(
      NodeKeyStore.open({ service: 'conflict' }),
    )
  })
})

describe('adversarial keyIDs', () => {
  test.each([
    '../../../etc/passwd',
    '..\\..\\windows\\system32',
    '/absolute/path',
    'nested/../../escape',
  ])('the path-traversal keyID %j touches nothing outside the lockPath', async (keyID) => {
    const { readdirSync } = await import('node:fs')
    const store = new NodeKeyStore({ service: 'traversal', lockPath })

    const entry = store.entry(keyID)
    expect(entry.keyID).toBe(keyID)
    const key = await entry.provideAsync()
    expect(key).toHaveLength(32)

    expect(mockKeyring[keyID]).toBeDefined()
    expect(readdirSync(dir)).toEqual([])
  })

  test.each(['__proto__', 'constructor', 'prototype'])(
    'the prototype-pollution keyID %j behaves as an ordinary key',
    async (keyID) => {
      const store = new NodeKeyStore({ service: `pollution-${keyID}` })
      const entry = store.entry(keyID)
      expect(entry.keyID).toBe(keyID)
      expect(await entry.getAsync()).toBeNull()
      const key = await entry.provideAsync()
      expect(await entry.getAsync()).toEqual(key)
    },
  )
})

describe('corrupt credentials', () => {
  test('a non-base64 stored credential throws rather than yielding a bad key', async () => {
    const store = new NodeKeyStore({ service: 'corrupt' })
    mockKeyring.user = 'not!valid!base64!'
    await expect(store.entry('user').getAsync()).rejects.toThrow()
  })

  test('a truncated key throws rather than signing with the wrong length', async () => {
    const store = new NodeKeyStore({ service: 'truncated' })
    mockKeyring.user = toB64(new Uint8Array(8))
    await expect(store.provideIdentity('user')).rejects.toThrow()
  })
})
