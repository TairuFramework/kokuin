import { expect, test } from 'vitest'

import { UnreadableControllerLogError } from '../src/index.js'

test.each([
  {
    error: new UnreadableControllerLogError('did:kokuin:test'),
    parent: Error,
    name: 'UnreadableControllerLogError',
    message: 'Unreadable controller log for did:kokuin:test',
    did: 'did:kokuin:test',
    code: 'KK02',
    data: { reason: 'CONTROLLER_LOG_UNREADABLE', did: 'did:kokuin:test' },
  },
])('$name', ({ error, parent, ...expected }) => {
  expect(error).toBeInstanceOf(parent)
  expect(error).toMatchObject(expected)
  expect(error.data).toEqual(expected.data)
})
