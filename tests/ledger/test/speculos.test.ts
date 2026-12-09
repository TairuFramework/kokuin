import { agreementPath, authorityPath, deriveKeyMaterial } from '@kokuin/controller'
import { HDKeyStore } from '@kokuin/deterministic'
import {
  CLA,
  createLedgerIdentityProvider,
  encodeDerivationPath,
  INS,
  type LedgerTransport,
} from '@kokuin/ledger-device'
import { isSigningIdentity, verifyToken } from '@kokuin/token'
import { mnemonicToSeedSync } from '@scure/bip39'
import { beforeEach, describe, expect, test } from 'vitest'

type EncodeAPDUParams = { cla: number; ins: number; p1: number; p2: number; data?: Uint8Array }

const SPECULOS_API_URL = process.env.SPECULOS_URL ?? 'http://127.0.0.1:9999'
const SPECULOS_AVAILABLE = await checkSpeculosAvailable()

const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

const TEST_PATH = "m/44'/876'/0'"

const SW_OK = 0x9000
const SW_USER_REJECTED = 0x6985
const SW_INVALID_DATA = 0x6a80

async function checkSpeculosAvailable(): Promise<boolean> {
  try {
    const response = await fetch(`${SPECULOS_API_URL}/events?currentscreenonly=true`, {
      signal: AbortSignal.timeout(2000),
    })
    return response.ok
  } catch {
    return false
  }
}

type AutomationAction = [string, number, boolean]
type AutomationRule = { regexp: string; actions: Array<AutomationAction> }
type AutomationRuleset = { version: number; rules: Array<AutomationRule> }

const ADVANCE: Array<AutomationAction> = [
  ['button', 2, true],
  ['button', 2, false],
]

const CONFIRM: Array<AutomationAction> = [
  ['button', 1, true],
  ['button', 2, true],
  ['button', 1, false],
  ['button', 2, false],
]

const REVIEW_PAGE_PATTERNS = [
  'Review message',
  'Review key',
  'Account',
  'Digest',
  'Profile',
  'Generation',
  'Sequence',
  'Warning',
]

function advanceRule(pattern: string): AutomationRule {
  return { regexp: pattern, actions: ADVANCE }
}

function confirmRule(pattern: string): AutomationRule {
  return { regexp: pattern, actions: CONFIRM }
}

const APPROVE_RULES: AutomationRuleset = {
  version: 1,
  rules: [
    ...REVIEW_PAGE_PATTERNS.map(advanceRule),
    confirmRule('Sign message'),
    confirmRule('Export seed'),
  ],
}

const REJECT_RULES: AutomationRuleset = {
  version: 1,
  rules: [
    ...REVIEW_PAGE_PATTERNS.map(advanceRule),
    advanceRule('Sign message'),
    advanceRule('Export seed'),
    confirmRule('Reject message'),
    confirmRule('Reject operation'),
  ],
}

async function setAutomation(ruleset: AutomationRuleset): Promise<void> {
  const response = await fetch(`${SPECULOS_API_URL}/automation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(ruleset),
  })
  if (!response.ok) {
    throw new Error(`Speculos automation error: ${response.status} ${response.statusText}`)
  }
}

function encodeAPDU({ cla, ins, p1, p2, data }: EncodeAPDUParams): string {
  const dataHex = data != null ? Buffer.from(data).toString('hex') : ''
  const lc = data != null ? data.length : 0
  return (
    cla.toString(16).padStart(2, '0') +
    ins.toString(16).padStart(2, '0') +
    p1.toString(16).padStart(2, '0') +
    p2.toString(16).padStart(2, '0') +
    lc.toString(16).padStart(2, '0') +
    dataHex
  )
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0)
  return Uint8Array.from(hex.match(/.{2}/g)?.map((b: string) => Number.parseInt(b, 16)) ?? [])
}

type APDUResponse = { data: Uint8Array; sw: number }

async function exchangeAPDU(apduHex: string): Promise<APDUResponse> {
  const response = await fetch(`${SPECULOS_API_URL}/apdu`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ data: apduHex }),
    keepalive: false,
  })

  if (!response.ok) {
    throw new Error(`Speculos APDU error: ${response.status} ${response.statusText}`)
  }

  const result = (await response.json()) as { data: string }
  const responseHex = result.data
  const sw = Number.parseInt(responseHex.slice(-4), 16)
  return { data: hexToBytes(responseHex.slice(0, -4)), sw }
}

function createSpeculosTransport(): LedgerTransport {
  return {
    async send(
      cla: number,
      ins: number,
      p1: number,
      p2: number,
      data?: Uint8Array,
    ): Promise<Uint8Array> {
      const { data: responseData, sw } = await exchangeAPDU(encodeAPDU({ cla, ins, p1, p2, data }))
      if (sw !== SW_OK) {
        throw new Error(`APDU error: status word 0x${sw.toString(16)}`)
      }
      return responseData
    },
  }
}

beforeEach(async () => {
  if (!SPECULOS_AVAILABLE) return
  await setAutomation(APPROVE_RULES)
})

describe.skipIf(!SPECULOS_AVAILABLE)('Ledger app: APDU protocol', () => {
  test('GET_APP_VERSION returns 3 bytes', async () => {
    const transport = createSpeculosTransport()
    const response = await transport.send(CLA, INS.GET_APP_VERSION, 0x00, 0x00)
    expect(response.length).toBe(3)
    expect(response[0]).toBe(0)
    expect(response[1]).toBe(1)
    expect(response[2]).toBe(0)
  })

  test('GET_PUBLIC_KEY returns 32-byte Ed25519 public key', async () => {
    const transport = createSpeculosTransport()
    const pathBytes = encodeDerivationPath(TEST_PATH)
    const response = await transport.send(CLA, INS.GET_PUBLIC_KEY, 0x00, 0x00, pathBytes)
    expect(response.length).toBe(32)
  })

  test('GET_PUBLIC_KEY is deterministic for same path', async () => {
    const transport = createSpeculosTransport()
    const pathBytes = encodeDerivationPath(TEST_PATH)
    const a = await transport.send(CLA, INS.GET_PUBLIC_KEY, 0x00, 0x00, pathBytes)
    const b = await transport.send(CLA, INS.GET_PUBLIC_KEY, 0x00, 0x00, pathBytes)
    expect(a).toEqual(b)
  })

  test('GET_PUBLIC_KEY returns different keys for different paths', async () => {
    const transport = createSpeculosTransport()
    const path0 = encodeDerivationPath(TEST_PATH)
    const path1 = encodeDerivationPath("m/44'/876'/1'")
    const a = await transport.send(CLA, INS.GET_PUBLIC_KEY, 0x00, 0x00, path0)
    const b = await transport.send(CLA, INS.GET_PUBLIC_KEY, 0x00, 0x00, path1)
    expect(a).not.toEqual(b)
  })
})

describe.skipIf(!SPECULOS_AVAILABLE)('Ledger app: review rejection and guards', () => {
  test('SIGN_MESSAGE returns 0x6985 when the review is rejected', async () => {
    await setAutomation(REJECT_RULES)

    const pathBytes = encodeDerivationPath(TEST_PATH)
    const message = new TextEncoder().encode('reject-me')
    const data = new Uint8Array(pathBytes.length + message.length)
    data.set(pathBytes)
    data.set(message, pathBytes.length)

    const { data: responseData, sw } = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: INS.SIGN_MESSAGE, p1: 0x00, p2: 0x00, data }),
    )
    expect(sw).toBe(SW_USER_REJECTED)
    expect(responseData.length).toBe(0)
  })

  test('rejected review returns a deny status', async () => {
    await setAutomation(REJECT_RULES)

    const data = encodeDerivationPath(agreementPath({ profile: 0, gen: 0, seq: 0 }))
    const response = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: INS.EXPORT_KA_SEED, p1: 0x00, p2: 0x00, data }),
    )
    expect(response.sw).toBe(SW_USER_REJECTED)
    expect(response.data.length).toBe(0)
  })

  test.each([
    authorityPath({ profile: 0, gen: 0, seq: 0 }),
    TEST_PATH,
    "m/45'/876'/0'/0'/1'/0'/0'",
    "m/44'/877'/0'/0'/1'/0'/0'",
    "m/44'/876'/1'/0'/1'/0'/0'",
  ])('rejects a non-agreement path: %s', async (path) => {
    const data = encodeDerivationPath(path)
    const response = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: INS.EXPORT_KA_SEED, p1: 0x00, p2: 0x00, data }),
    )
    expect(response.sw).toBe(SW_INVALID_DATA)
    expect(response.data.length).toBe(0)
  })

  test.each([
    new Uint8Array([0]),
    encodeDerivationPath("m/44'/876'/0'/0'/1'/0'"),
    encodeDerivationPath("m/44'/876'/0'/0'/1'/0'/0'/0'"),
    encodeDerivationPath("m/44'/876'/0'/0'/1'/0'/0'").slice(0, -1),
    new Uint8Array([...encodeDerivationPath("m/44'/876'/0'/0'/1'/0'/0'"), 0]),
    ...Array.from({ length: 7 }, (_, index) => {
      const data = encodeDerivationPath("m/44'/876'/0'/0'/1'/0'/0'")
      data[1 + index * 4] = 0
      return data
    }),
  ])('rejects malformed agreement path bytes: %j', async (data) => {
    const response = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: INS.EXPORT_KA_SEED, p1: 0x00, p2: 0x00, data }),
    )
    expect(response.sw).toBe(SW_INVALID_DATA)
    expect(response.data.length).toBe(0)
  })

  test('removed ECDH instruction is unavailable', async () => {
    const response = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: 0x04, p1: 0x00, p2: 0x00 }),
    )
    expect(response.sw).toBe(0x6d00)
    expect(response.data.length).toBe(0)
  })

  test('SIGN_MESSAGE continuation after a completed signature returns 0x6A80', async () => {
    const pathBytes = encodeDerivationPath(TEST_PATH)
    const message = new TextEncoder().encode('done')
    const first = new Uint8Array(pathBytes.length + message.length)
    first.set(pathBytes)
    first.set(message, pathBytes.length)
    const completed = await exchangeAPDU(
      encodeAPDU({ cla: CLA, ins: INS.SIGN_MESSAGE, p1: 0x00, p2: 0x00, data: first }),
    )
    expect(completed.sw).toBe(SW_OK)
    expect(completed.data.length).toBe(64)

    const stale = await exchangeAPDU(
      encodeAPDU({
        cla: CLA,
        ins: INS.SIGN_MESSAGE,
        p1: 0x80,
        p2: 0x00,
        data: new Uint8Array([0x41]),
      }),
    )
    expect(stale.sw).toBe(SW_INVALID_DATA)
    expect(stale.data.length).toBe(0)
  })
})

describe.skipIf(!SPECULOS_AVAILABLE)('Ledger app + ledger-identity integration', () => {
  test('provideIdentity() returns SigningIdentity with valid DID', async () => {
    const provider = createLedgerIdentityProvider({ transport: createSpeculosTransport() })
    const identity = await provider.provideIdentity('2')
    expect(identity.id).toMatch(/^did:key:z/)
    expect(isSigningIdentity(identity)).toBe(true)
  })

  test('signToken() produces verifiable JWT', async () => {
    const provider = createLedgerIdentityProvider({ transport: createSpeculosTransport() })
    const identity = await provider.provideIdentity('2')
    const token = await identity.signToken({ payload: { data: 'speculos-test' } })
    expect(token.payload.iss).toBe(identity.id)
    const verified = await verifyToken({ token: `${token.data}.${token.signature}` })
    expect(verified.payload.data).toBe('speculos-test')
  })
})

describe.skipIf(!SPECULOS_AVAILABLE)('Ledger app + hd-keystore cross-compatibility', () => {
  test('same mnemonic produces same DID', async () => {
    const provider = createLedgerIdentityProvider({ transport: createSpeculosTransport() })
    const ledgerIdentity = await provider.provideIdentity('2')

    const hdStore = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const hdIdentity = await hdStore.provideIdentity('2')

    expect(ledgerIdentity.id).toBe(hdIdentity.id)
  })

  test('tokens from both sources are verifiable and share same issuer', async () => {
    const provider = createLedgerIdentityProvider({ transport: createSpeculosTransport() })
    const ledgerIdentity = await provider.provideIdentity('2')

    const hdStore = HDKeyStore.fromMnemonic({ mnemonic: MNEMONIC })
    const hdIdentity = await hdStore.provideIdentity('2')

    const ledgerToken = await ledgerIdentity.signToken({ payload: { source: 'ledger' } })
    const hdToken = await hdIdentity.signToken({ payload: { source: 'hd' } })

    const ledgerVerified = await verifyToken({
      token: `${ledgerToken.data}.${ledgerToken.signature}`,
    })
    const hdVerified = await verifyToken({ token: `${hdToken.data}.${hdToken.signature}` })

    expect(ledgerVerified.payload.iss).toBe(hdVerified.payload.iss)
  })

  test('exported ka seed equals the software derivation', async () => {
    await fetch(`${SPECULOS_API_URL}/events`, { method: 'DELETE' })
    const provider = createLedgerIdentityProvider({ transport: createSpeculosTransport() })
    const params = { profile: 2, gen: 3, seq: 4 }
    const expected = deriveKeyMaterial({
      seed: mnemonicToSeedSync(MNEMONIC),
      path: agreementPath(params),
      alg: 'X-Wing',
    })
    const exported = await provider.exportAgreementSeed(params)

    expect(exported.length).toBe(32)
    expect(exported).toEqual(expected)
    const response = await fetch(`${SPECULOS_API_URL}/events`)
    const review = (await response.json()) as { events: Array<{ text: string }> }
    const text = review.events.map((event) => event.text).join(' ')
    expect(text).toMatch(/Profile.*2.*Generation.*3.*Sequence.*4/s)
    const warning =
      'Exports a decryption key to this computer. Anything encrypted to it can be read there.'
    expect(text).toMatch(new RegExp(warning.replaceAll('.', '\\.').split(' ').join('.*'), 's'))
  })
})
