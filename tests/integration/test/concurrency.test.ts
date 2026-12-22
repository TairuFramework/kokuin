import { HozonDB } from '@hozon/db'
import {
  type ControllerLog,
  createInception,
  createRevoke,
  didFromInception,
  foldLog,
  type RevokeEvent,
  type SignedEvent,
} from '@kokuin/controller'
import {
  type ControllerStoreAPI,
  controllerStoreDefinition,
  getControllerStore,
} from '@kokuin/store-controller'
import {
  type DelegationStoreAPI,
  delegationStoreDefinition,
  getDelegationStore,
} from '@kokuin/store-delegation'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'

import { backendsNamed } from '../src/backends.js'

const ROUNDS = 20

function hlc(counter: number): string {
  return counter.toString().padStart(12, '0')
}

function race(round: number, write: (store: 0 | 1, counter: number) => Promise<unknown>) {
  const highStore = round % 2 === 0 ? 1 : 0
  const lowStore = highStore === 0 ? 1 : 0
  const writes =
    Math.floor(round / 2) % 2 === 0
      ? [() => write(lowStore, 1), () => write(highStore, 2)]
      : [() => write(highStore, 2), () => write(lowStore, 1)]
  return Promise.all(writes.map((start) => start()))
}

const postgresBackends = backendsNamed('postgres')

if (postgresBackends.length === 0) {
  test.skip('concurrent writers need Postgres', () => {})
}

describe.each(postgresBackends)('$name', (b) => {
  let first: HozonDB
  let second: HozonDB
  let stores: [DelegationStoreAPI, DelegationStoreAPI]

  beforeAll(async () => {
    first = new HozonDB({ adapter: await b.createAdapter() })
    first.register(delegationStoreDefinition)
    const firstStore = await getDelegationStore(first)
    second = new HozonDB({ adapter: await b.reopen() })
    second.register(delegationStoreDefinition)
    stores = [firstStore, await getDelegationStore(second)]
  }, 120_000)

  afterAll(async () => {
    await first?.close()
    await second?.close()
    await b.cleanup()
  })

  test('concurrent addDelegationToken on one key keeps the higher hlc', async () => {
    for (let round = 0; round < ROUNDS; round++) {
      const key = { grantor: `did:key:g-${round}`, audience: `did:key:a-${round}` }
      const token = (counter: number) => {
        return {
          ...key,
          jti: `jti-${round}-${counter}`,
          token: `token-${round}-${counter}`,
          resource: 'doc:1',
          act: 'write',
          exp: 5_000_000_000,
          hlc: hlc(counter),
        }
      }
      await race(round, (store, counter) => stores[store].addDelegationToken(token(counter)))
      const rows = await stores[0].getDelegationTokens(key)
      expect(rows.map((row) => [row.jti, row.hlc])).toEqual([[`jti-${round}-2`, hlc(2)]])
    }
  })

  test('concurrent addRevocation on one key keeps the higher hlc', async () => {
    for (let round = 0; round < ROUNDS; round++) {
      const jti = `jti-revoked-${round}`
      const revokerDID = `did:key:r-${round}`
      const revocation = (counter: number) => {
        return {
          jti,
          revoker_did: revokerDID,
          revoked_iat: 1_700_000_000 + counter,
          revocation_token: `revocation-${round}-${counter}`,
          verified_at: null,
          cap_exp: null,
          hlc: hlc(counter),
        }
      }
      await race(round, (store, counter) => stores[store].addRevocation(revocation(counter)))
      const row = await stores[0].getRevocationByIssuer({ jti, issuer: revokerDID })
      expect([row?.revocation_token, row?.hlc]).toEqual([`revocation-${round}-2`, hlc(2)])
    }
  })
})

describe.each(postgresBackends)('$name controller log merges', (b) => {
  let first: HozonDB
  let second: HozonDB
  let stores: [ControllerStoreAPI, ControllerStoreAPI]

  beforeAll(async () => {
    first = new HozonDB({ adapter: await b.createAdapter() })
    first.register(controllerStoreDefinition)
    const firstStore = await getControllerStore(first)
    second = new HozonDB({ adapter: await b.reopen() })
    second.register(controllerStoreDefinition)
    stores = [firstStore, await getControllerStore(second)]
  }, 120_000)

  afterAll(async () => {
    await first?.close()
    await second?.close()
    await b.cleanup()
  })

  function append(marker: SignedEvent<RevokeEvent>) {
    return async (current: ControllerLog | undefined): Promise<ControllerLog> => {
      await new Promise((resolve) => setTimeout(resolve, 20))
      return { chain: current?.chain ?? [], events: [...(current?.events ?? []), marker] }
    }
  }

  test('concurrent merges on an existing row from two connections both land', async () => {
    const root = { seed: new Uint8Array(32).fill(3), profile: 0 }
    const first = await createInception(root)
    const controller = didFromInception(first.event)
    const folded = await foldLog({ did: controller, input: { chain: [first], events: [] } })
    if (!folded.ok) throw new Error(folded.reason)
    const marker = (target: string) => {
      return createRevoke({
        did: controller,
        head: folded.head,
        signer: { root },
        parents: [folded.head.epoch],
        target,
      })
    }
    const one = await marker('event-1')
    const two = await marker('event-2')
    for (let round = 0; round < ROUNDS; round++) {
      const did = `did:kokuin:merge-race-${round}`
      await stores[0].merge({ did, update: async () => ({ chain: [], events: [] }) })
      await race(round, (store, counter) =>
        stores[store].merge({ did, update: append(counter === 1 ? one : two) }),
      )
      const names = (await stores[0].get(did))?.events.map((signed) =>
        signed.event.t === 'rev' ? signed.event.x : undefined,
      )
      expect(names?.sort()).toEqual(['event-1', 'event-2'])
    }
  })
})
