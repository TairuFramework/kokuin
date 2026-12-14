import { stringifyToken } from '@kokuin/token'
import { describe, expect, test } from 'vitest'

import { checkCapability, createCapability } from '../src/index.js'
import { authorityIdentity as randomIdentity } from './authority-fixture.js'

describe('attenuation at the last hop (independent reproduction)', () => {
  test('a narrowed sub-capability cannot wield the parent wildcard grant', async () => {
    const profile = await randomIdentity()
    const manager = await randomIdentity()
    const device = await randomIdentity()

    const parent = await createCapability({
      signer: profile,
      payload: {
        sub: profile.id,
        aud: manager.id,
        act: '*',
        res: '*',
      },
    })
    const parentRaw = stringifyToken(parent)

    const narrow = await createCapability({
      signer: manager,
      payload: { sub: profile.id, aud: device.id, act: 'read', res: 'doc:A', cap: parentRaw },
      header: undefined,
      parentCapability: parentRaw,
    })

    let refused: string | undefined
    try {
      await checkCapability({
        permission: { act: 'revoke', res: 'did:kokuin:zVictim' },
        payload: narrow.payload as never,
      })
    } catch (err) {
      refused = (err as Error).message
    }

    let allowed = true
    try {
      await checkCapability({
        permission: { act: 'read', res: 'doc:A' },
        payload: narrow.payload as never,
      })
    } catch {
      allowed = false
    }

    expect(refused).toBeDefined()
    expect(allowed).toBe(true)
  })
})
