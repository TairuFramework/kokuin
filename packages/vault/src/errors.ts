import { CodedError, type CodedErrorParams } from '@sozai/error'

import { VaultErrors } from './error-registry.js'

const PIN = Symbol('pin')

export type VaultErrorParams = CodedErrorParams
export type VaultErrorOptions = ErrorOptions
export type NoAvailableFactorParams = { kind: string }
export type InvalidVaultFactorsParams = { reason: string }
export type UnsupportedVaultSuiteParams = { suite: number }
export type VaultTamperedParams = { message: string; options?: ErrorOptions }
export type VaultSecretRejectedParams = {
  kinds: Array<string>
  [PIN]?: { attemptsRemaining: number; retryAfter: number }
  options?: ErrorOptions & { keyID?: string }
}
export type VaultPinRejectedParams = {
  keyID: string
  options: ErrorOptions & { attemptsRemaining: number; retryAfter: number }
}

export class VaultError extends CodedError {
  constructor(params: CodedErrorParams) {
    super(params)
    this.name = 'VaultError'
  }
}

export class NoAvailableFactor extends VaultError {
  #kind: string

  constructor({ kind }: NoAvailableFactorParams) {
    super(
      VaultErrors.params('VAULT_FACTOR_UNAVAILABLE', {
        message: `No available vault factor of kind "${kind}" on this device`,
        data: { kind },
      }),
    )

    this.name = 'NoAvailableFactor'
    this.#kind = kind
  }

  get kind(): string {
    return this.#kind
  }
}

export class InvalidVaultFactors extends VaultError {
  constructor({ reason }: InvalidVaultFactorsParams) {
    super(
      VaultErrors.params('VAULT_FACTORS_INVALID', {
        message: `Invalid vault factor list: ${reason}`,
      }),
    )
    this.name = 'InvalidVaultFactors'
  }
}

export class UnsupportedVaultSuite extends VaultError {
  #suite: number

  constructor({ suite }: UnsupportedVaultSuiteParams) {
    super(
      VaultErrors.params('VAULT_SUITE_UNSUPPORTED', {
        message: `Unsupported vault suite ${suite}`,
        data: { suite },
      }),
    )
    this.name = 'UnsupportedVaultSuite'
    this.#suite = suite
  }

  get suite(): number {
    return this.#suite
  }
}

export class VaultTampered extends VaultError {
  constructor({ message, options }: VaultTamperedParams) {
    super(
      VaultErrors.params('VAULT_TAMPERED', {
        message,
        ...(options && 'cause' in options ? { cause: options.cause } : {}),
      }),
    )
    this.name = 'VaultTampered'
  }
}

export class VaultSecretRejected extends VaultError {
  #kinds: Array<string>

  constructor({ kinds, options, [PIN]: pin }: VaultSecretRejectedParams) {
    const keyID = options?.keyID

    super(
      VaultErrors.params(pin ? 'VAULT_PIN_REJECTED' : 'VAULT_SECRET_REJECTED', {
        message: `Vault ${kinds.join(' and ')} rejected${keyID == null ? '' : ` for key ${keyID}`}. If the secret is known to be correct, the wrapping's factor descriptors or ciphertext may have been altered -- the two are indistinguishable at this point.`,
        data: { kinds: [...kinds], ...pin },
        ...(options && 'cause' in options ? { cause: options.cause } : {}),
      }),
    )

    this.name = 'VaultSecretRejected'
    this.#kinds = kinds
  }

  get kinds(): Array<string> {
    return this.#kinds
  }
}

export class VaultPinRejected extends VaultSecretRejected {
  #attemptsRemaining: number
  #retryAfter: number

  constructor({ keyID, options }: VaultPinRejectedParams) {
    super({
      kinds: ['pin'],
      options: { cause: options.cause, keyID },
      [PIN]: { attemptsRemaining: options.attemptsRemaining, retryAfter: options.retryAfter },
    })
    this.name = 'VaultPinRejected'
    this.#attemptsRemaining = options.attemptsRemaining
    this.#retryAfter = options.retryAfter
  }

  get attemptsRemaining(): number {
    return this.#attemptsRemaining
  }

  get retryAfter(): number {
    return this.#retryAfter
  }
}
