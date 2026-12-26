import type { FactorDescriptor } from '@kokuin/vault'
import { type Check, checkInput, readJSON } from '@sozai/json'

export function readColumn<T>(value: unknown, check: Check<T>): T {
  const result =
    typeof value === 'string' ? readJSON({ text: value, check }) : checkInput(value, check)
  return result.orThrow()
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isAttributes(value: unknown): value is Record<string, string> {
  return isRecord(value) && Object.values(value).every((attribute) => typeof attribute === 'string')
}

export function isDescriptors(value: unknown): value is Array<FactorDescriptor> {
  return (
    Array.isArray(value) &&
    value.every(
      (factor) => isRecord(factor) && typeof factor.kind === 'string' && isRecord(factor.params),
    )
  )
}
