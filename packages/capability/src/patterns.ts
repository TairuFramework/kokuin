import { CapabilityErrors } from './error-registry.js'
import type { Permission } from './types.js'

export function isStringOrStringArray(value: unknown): value is string | Array<string> {
  if (typeof value === 'string') {
    return true
  }
  if (Array.isArray(value)) {
    return value.every((item) => typeof item === 'string')
  }
  return false
}

const VALID_COMPONENT_RE = /^[a-zA-Z0-9_\-.:#]+$/
// biome-ignore lint/suspicious/noControlCharactersInRegex: intentional check for control characters
const CONTROL_CHAR_RE = /[\x00-\x1f]/

export function assertValidPattern(value: string | Array<string>): void {
  if (Array.isArray(value)) {
    for (const v of value) {
      assertValidPattern(v)
    }
    return
  }

  if (value === '*') {
    return
  }

  if (value === '') {
    throw CapabilityErrors.create('INVALID_PATTERN', { message: 'Invalid pattern: empty string' })
  }

  if (CONTROL_CHAR_RE.test(value)) {
    throw CapabilityErrors.create('INVALID_PATTERN', {
      message: 'Invalid pattern: contains control characters',
    })
  }

  if (value.startsWith('/') || value.endsWith('/')) {
    throw CapabilityErrors.create('INVALID_PATTERN', {
      message: 'Invalid pattern: leading or trailing slash',
    })
  }

  if (value.includes('//')) {
    throw CapabilityErrors.create('INVALID_PATTERN', { message: 'Invalid pattern: double slash' })
  }

  if (value.includes('../') || value.includes('./')) {
    throw CapabilityErrors.create('INVALID_PATTERN', { message: 'Invalid pattern: path traversal' })
  }

  const parts = value.split('/')
  for (const [i, part] of parts.entries()) {
    if (part === '*') {
      if (i !== parts.length - 1) {
        throw CapabilityErrors.create('INVALID_PATTERN', {
          message: 'Invalid pattern: wildcard must be the last component',
        })
      }
    } else if (part.includes('*')) {
      throw CapabilityErrors.create('INVALID_PATTERN', {
        message: 'Invalid pattern: wildcard must be a standalone component',
      })
    } else if (!VALID_COMPONENT_RE.test(part)) {
      throw CapabilityErrors.create('INVALID_PATTERN', {
        message: 'Invalid pattern: invalid characters',
      })
    }
  }
}

export type IsMatchParams = { expected: string; actual: string }

export function isMatch({ actual, expected }: IsMatchParams): boolean {
  return expected === actual || actual === '*'
}

export type HasPartsMatchParams = { expected: string; actual: string }

export function hasPartsMatch({ actual, expected }: HasPartsMatchParams): boolean {
  const expectedParts = expected.split('/')
  const actualParts = actual.split('/')
  for (let i = 0; i < actualParts.length; i++) {
    const grantPart = actualParts[i]
    if (grantPart === '*') {
      return true
    }
    if (i >= expectedParts.length) {
      return false
    }
    if (grantPart !== expectedParts[i]) {
      return false
    }
  }
  return expectedParts.length === actualParts.length
}

export type HasPermissionParams = { expected: Permission; granted: Permission }

export function hasPermission({ granted, expected }: HasPermissionParams): boolean {
  if (!isPermission(granted) || !isPermission(expected)) {
    return false
  }
  return permits({ granted, expected })
}

function isPermission(value: Permission): boolean {
  return isStringOrStringArray(value.act) && isStringOrStringArray(value.res)
}

function permits({ granted, expected }: HasPermissionParams): boolean {
  if (Array.isArray(expected.act)) {
    return expected.act.every((act) => permits({ expected: { act, res: expected.res }, granted }))
  }
  if (Array.isArray(expected.res)) {
    return expected.res.every((res) => permits({ expected: { act: expected.act, res }, granted }))
  }
  if (Array.isArray(granted.act)) {
    return granted.act.some((act) => permits({ expected, granted: { act, res: granted.res } }))
  }
  if (Array.isArray(granted.res)) {
    return granted.res.some((res) => permits({ expected, granted: { act: granted.act, res } }))
  }
  if (granted.act === '' || granted.res === '') {
    return false
  }
  if (
    isMatch({ expected: expected.act, actual: granted.act }) &&
    isMatch({ expected: expected.res, actual: granted.res })
  ) {
    return true
  }
  return (
    hasPartsMatch({ expected: expected.act, actual: granted.act }) &&
    hasPartsMatch({ expected: expected.res, actual: granted.res })
  )
}
