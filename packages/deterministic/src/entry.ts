import type { KeyEntry } from '@kokuin/token'

import { derivePrivateKey } from './derivation.js'

export type HDKeyEntryParams = {
  seed: Uint8Array
  keyID: string
  path: string
}

export class HDKeyEntry implements KeyEntry<Uint8Array> {
  #seed: Uint8Array
  #keyID: string
  #path: string
  #cachedKey?: Uint8Array

  constructor(params: HDKeyEntryParams) {
    this.#seed = params.seed
    this.#keyID = params.keyID
    this.#path = params.path
  }

  get keyID(): string {
    return this.#keyID
  }

  get path(): string {
    return this.#path
  }

  #derive(): Uint8Array {
    this.#cachedKey ??= derivePrivateKey({ seed: this.#seed, path: this.#path })
    return this.#cachedKey
  }

  async getAsync(): Promise<Uint8Array | null> {
    return this.#derive()
  }

  async provideAsync(): Promise<Uint8Array> {
    return this.#derive()
  }
}
