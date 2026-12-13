import { expect, test } from 'vitest'

import * as epoch from '../src/epoch.js'
import * as fold from '../src/fold.js'
import * as engine from '../src/fold-engine.js'
import * as scope from '../src/fold-scope.js'
import * as members from '../src/members.js'

test.each([
  { module: epoch, name: 'epochFolding' },
  { module: fold, name: 'logFolding' },
  { module: members, name: 'memberMatching' },
  { module: members, name: 'namesRoot' },
])('fold modules keep $name private', ({ module, name }) => {
  expect(module).not.toHaveProperty(name)
})

test('fold engine exports only the public module inputs and scope', () => {
  const publicNames = new Set([
    ...Object.keys(epoch),
    ...Object.keys(fold),
    ...Object.keys(members),
    ...Object.keys(scope),
  ])
  expect(Object.keys(engine).sort()).toEqual([...publicNames].sort())
})
