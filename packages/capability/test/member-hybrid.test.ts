import { type ControllerLog, createControllerResolver } from '@kokuin/controller'
import { type MemberQuery, verifyToken } from '@kokuin/token'
import { expect, test } from 'vitest'

import fixture from '../../controller/test/fixtures/member-hybrid.json' with { type: 'json' }
import {
  type CapabilityPayload,
  checkDelegationChain,
  MEMBER_GRANT_KEY_MISMATCH,
} from '../src/index.js'

for (const c of fixture.grants)
  test(`mbr ${c.alg}`, async () => {
    const run = async () => {
      const { payload } = await verifyToken<CapabilityPayload>({
        token: c.token,
        payloadType: 'member-grant',
        atTime: 1_800_000_000,
      })
      const resolver = createControllerResolver({
        loadLog: async () => fixture.log as ControllerLog,
      })
      const method =
        c.alg === 'same-leaf-different-authority'
          ? {
              ...resolver,
              resolveMember: async ({
                subject,
                member,
              }: {
                subject: string
                member: MemberQuery
              }) => {
                if (!resolver.resolveMember) throw new Error('Missing member resolver')
                return resolver.resolveMember({
                  subject,
                  member: { ...member, did: fixture.memberDID },
                })
              },
            }
          : resolver
      await checkDelegationChain({
        payload,
        capabilities: [],
        atTime: 1_800_000_000,
        methods: [method],
      })
    }
    if (c.accepted) await expect(run()).resolves.toBeUndefined()
    else if (c.alg === 'same-leaf-different-authority') {
      await expect(run()).rejects.toThrow(MEMBER_GRANT_KEY_MISMATCH)
    } else await expect(run()).rejects.toThrow()
  })
