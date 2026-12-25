import type { ConformanceSuite, ControllerImplementation } from '@kokuin/controller-conformance'
import { runControllerConformance } from '@kokuin/controller-conformance'
import { expect, test, vi } from 'vitest'

type RegisteredTest = { path: string; run: () => void | Promise<void> }

function collectTests(impl: ControllerImplementation): Array<RegisteredTest> {
  const path: Array<string> = []
  const tests: Array<RegisteredTest> = []
  const suite: ConformanceSuite = {
    describe: (name, fn) => {
      path.push(name)
      fn()
      path.pop()
    },
    expect,
    test: (name, run) => {
      tests.push({ path: [...path, name].join(' > '), run })
    },
  }
  runControllerConformance({ suite, impl })
  return tests
}

test.each(['epoch merge', 'management members'])(
  'a failing setup of "%s" runs once and fails each of its tests in a runner that does not wait for describe',
  async (group) => {
    const failure = new Error('inception failed')
    const createInception = vi.fn(() => Promise.reject(failure))
    const impl = {
      name: 'failing',
      createInception,
    } as unknown as ControllerImplementation

    const tests = collectTests(impl).filter(({ path }) => path.includes(` > ${group} > `))

    expect(tests.length).toBeGreaterThan(0)
    for (const { run } of tests) {
      await expect(run()).rejects.toBe(failure)
    }
    expect(createInception).toHaveBeenCalledTimes(1)
  },
)
