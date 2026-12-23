import { expect, test } from 'vitest'

import { RecordContentRefusalError, RecordSourceChangedError } from '../src/index.js'

test.each([
  {
    error: new RecordSourceChangedError(),
    parent: Error,
    name: 'RecordSourceChangedError',
    message: 'Record source changed while acquiring locks',
    code: 'KK06',
    data: { reason: 'RECORD_SOURCE_CHANGED' },
  },
  {
    error: new RecordContentRefusalError({ message: 'refused' }),
    parent: Error,
    name: 'RecordContentRefusalError',
    message: 'refused',
    code: 'KK02',
    data: { reason: 'RECORD_CONTENT_REFUSED' },
  },
])('$name', ({ error, parent, ...expected }) => {
  expect(error).toBeInstanceOf(parent)
  expect(error).toMatchObject(expected)
  expect(error.data).toEqual(expected.data)
})
