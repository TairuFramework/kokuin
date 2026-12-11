import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

export type NapiVerifyParams = {
  algorithm: number
  signature: Uint8Array
  message: Uint8Array
  publicKey: Uint8Array
}

export const NAPI_ABI_VERSION = 2

type NativeNapiBinding = {
  ABI_VERSION: number
  sign(algorithm: number, privateKey: Uint8Array, message: Uint8Array): Uint8Array
  signBatch(
    algorithms: Array<number>,
    privateKeys: Array<Uint8Array>,
    messages: Array<Uint8Array>,
  ): Promise<Array<Uint8Array>>
  blake3(input: Uint8Array, length: number): Uint8Array
  blake3Batch(inputs: Array<Uint8Array>, length: number): Promise<Array<Uint8Array>>
  verify(
    algorithm: number,
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean
  verifyBatch(
    algorithms: Array<number>,
    signatures: Array<Uint8Array>,
    messages: Array<Uint8Array>,
    publicKeys: Array<Uint8Array>,
  ): Promise<Array<boolean>>
}

function adaptBinding(native: NativeNapiBinding): NapiBinding {
  return {
    ABI_VERSION: native.ABI_VERSION,
    sign: ({ algorithm, privateKey, message }) => native.sign(algorithm, privateKey, message),
    signBatch: (items) => {
      return native.signBatch(
        items.map((item) => item.algorithm),
        items.map((item) => item.privateKey),
        items.map((item) => item.message),
      )
    },
    blake3: ({ input, length }) => native.blake3(input, length),
    blake3Batch: ({ inputs, length }) => native.blake3Batch(inputs, length),
    verify: ({ algorithm, signature, message, publicKey }) => {
      return native.verify(algorithm, signature, message, publicKey)
    },
    verifyBatch: (items) => {
      return native.verifyBatch(
        items.map((item) => item.algorithm),
        items.map((item) => item.signature),
        items.map((item) => item.message),
        items.map((item) => item.publicKey),
      )
    },
  }
}

export type NapiBindingSignParams = {
  algorithm: number
  privateKey: Uint8Array
  message: Uint8Array
}
export type NapiBindingBlake3Params = { input: Uint8Array; length: number }
export type NapiBindingBlake3BatchParams = { inputs: Array<Uint8Array>; length: number }

export type NapiBinding = {
  ABI_VERSION: number
  sign(params: NapiBindingSignParams): Uint8Array
  verify(params: NapiVerifyParams): boolean
  blake3(params: NapiBindingBlake3Params): Uint8Array
  signBatch(items: Array<NapiBindingSignParams>): Promise<Array<Uint8Array>>
  verifyBatch(items: Array<NapiVerifyParams>): Promise<Array<boolean>>
  blake3Batch(params: NapiBindingBlake3BatchParams): Promise<Array<Uint8Array>>
}

export type NapiLoadFailure = { reason: 'missing' | 'abi' | 'load'; path?: string; cause?: unknown }

function libc(): string {
  const header = (process.report?.getReport() as { header?: { glibcVersionRuntime?: string } })
    ?.header
  return header?.glibcVersionRuntime ? 'gnu' : 'musl'
}

export function napiTarget(): string {
  const base = `${process.platform}-${process.arch}`
  if (process.platform === 'linux') return `${base}-${libc()}`
  return process.platform === 'win32' ? `${base}-msvc` : base
}

export function napiBindingPath(): string {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const local = join(root, 'native', `kokuin-crypto-napi.${napiTarget()}.node`)
  if (existsSync(local)) return local
  try {
    return createRequire(import.meta.url).resolve(`@kokuin/crypto-napi-${napiTarget()}`)
  } catch {
    return local
  }
}

let cached: { binding: NapiBinding | null; failure?: NapiLoadFailure } | undefined

export function loadNapiBinding(): { binding: NapiBinding | null; failure?: NapiLoadFailure } {
  if (cached != null) return cached
  let path: string
  try {
    path = napiBindingPath()
  } catch (cause) {
    cached = { binding: null, failure: { reason: 'load', cause } }
    return cached
  }
  if (!existsSync(path)) {
    cached = { binding: null, failure: { reason: 'missing', path } }
    return cached
  }
  try {
    const binding = createRequire(import.meta.url)(path) as NativeNapiBinding
    cached =
      binding.ABI_VERSION === NAPI_ABI_VERSION
        ? { binding: adaptBinding(binding) }
        : { binding: null, failure: { reason: 'abi', path } }
  } catch (cause) {
    cached = { binding: null, failure: { reason: 'load', path, cause } }
  }
  return cached
}
