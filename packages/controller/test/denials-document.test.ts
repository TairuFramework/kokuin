import { encodePeer4, getPeer4ShortForm } from '@kokuin/token'
import { expect, test } from 'vitest'

import cases from '../../token/test/fixtures/document-denials.json' with { type: 'json' }
import { digestOf } from '../src/canonical.js'
import { foldEpochDetailed } from '../src/epoch.js'
import { createRemove, createRenew, createRevoke } from '../src/epoch-events.js'
import { createInception, createRotate, didFromInception, keyTarget } from '../src/events.js'
import { foldLog } from '../src/fold.js'
import { createControllerResolver } from '../src/resolver.js'
import { chainHead } from './chain-head.js'
import { createMember } from './member-fixture.js'

const seed = new Uint8Array(32).fill(1)
const inception = await createInception({ seed, profile: 0 })
const did = didFromInception(inception.event)
const peer = encodePeer4(cases.doc)
const write = cases.doc.verificationMethod[0]
if (!write) throw new Error('Missing write method')
const member = {
  did: peer.longForm,
  key: write.publicKeyMultibase,
  add: digestOf('member'),
  lease: 2000000000,
}
const otherKeys = await createMember(12)
const other = {
  did: otherKeys.did,
  key: otherKeys.key,
  add: digestOf('other'),
  lease: member.lease,
}
const signer = { root: { seed, profile: 0 } }

for (const item of cases.cases) {
  const ref = item.relationship === null ? null : Reflect.get(cases.doc, item.relationship)?.[0]
  const method = cases.doc.verificationMethod.find((method) => method.id === ref)
  const target = method ? keyTarget(method.publicKeyMultibase) : getPeer4ShortForm(peer.longForm)
  for (const source of ['snapshot', 'rev'] as const) {
    test(`${item.name} ${source} denies live, historical resolution cold and warm`, async () => {
      const rot = await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        state: await chainHead(did, [inception]),
        snapshot: { members: [member, other], deny: source === 'snapshot' ? [target] : [] },
      })
      const chain = [inception, rot]
      const initial = await foldLog({ did, input: { chain, events: [] } })
      if (!initial.ok) throw new Error(initial.reason)
      const rev = await createRevoke({
        signer,
        did,
        head: initial.head,
        parents: [initial.head.epoch],
        target,
      })
      const events = source === 'rev' ? [rev] : []
      const result = await foldLog({ did, input: { chain, events } })
      if (!result.ok) throw new Error(result.reason)
      expect(result.head.members.get(member.add)?.effective).toBe(false)
      for (const warm of [false, true]) {
        const resolver = createControllerResolver({ loadLog: async () => ({ chain, events }) })
        if (!resolver.resolveDenySet || !resolver.resolveMember || !resolver.resolveMemberHistoric)
          throw new Error('Missing member resolver')
        if (warm) await resolver.resolveDenySet(did)
        const query = { did: peer.longForm, gen: 0, add: member.add }
        await expect(resolver.resolveMember({ subject: did, member: query })).rejects.toThrow()
        await expect(
          resolver.resolveMemberHistoric({ subject: did, member: query }),
        ).rejects.toThrow()
      }
    })

    test(`${item.name} ${source} blocks member events and removed historical evidence`, async () => {
      const rot = await createRotate({
        seed,
        profile: 0,
        did,
        prior: inception.event,
        state: await chainHead(did, [inception]),
        snapshot: { members: [member, other], deny: source === 'snapshot' ? [target] : [] },
      })
      const chain = [inception, rot]
      const initial = await foldLog({ did, input: { chain, events: [] } })
      if (!initial.ok) throw new Error(initial.reason)
      const head = initial.head
      const rev = await createRevoke({ signer, did, head, parents: [head.epoch], target })
      const parents = [source === 'rev' ? digestOf(rev.event) : head.epoch]
      const memberParams = {
        signer: {
          member: {
            authorityPrivateKey: Uint8Array.from({ length: 64 }, (_, index) => index),
            add: member.add,
          },
        },
        did,
        head,
        parents,
      }
      const late = [
        await createRenew({ ...memberParams, add: other.add, lease: 2100000000 }),
        await createRemove({ ...memberParams, add: other.add }),
        await createRevoke({ ...memberParams, target: 'did:key:unrelated' }),
      ]
      const rmv = await createRemove({ signer, did, head, parents, add: member.add })
      const events = [...(source === 'rev' ? [rev] : []), ...late, rmv]
      const result = await foldLog({ did, input: { chain, events } })
      if (!result.ok) throw new Error(result.reason)
      const detail = await foldEpochDetailed({ did, chainStates: initial.states, events })
      if (!detail.ok) throw new Error(detail.reason)
      for (const event of late) {
        expect(detail.reasons.get(digestOf(event.event))).toBe(
          'signer is denied in the causal state',
        )
      }
      expect(result.rejected).toBe(3)
      expect(result.head.members.get(other.add)).toMatchObject({
        lease: other.lease,
        removed: false,
      })
      expect(result.head.members.get(member.add)?.lease).toBe(member.lease)
      for (const warm of [false, true]) {
        const resolver = createControllerResolver({ loadLog: async () => ({ chain, events }) })
        if (!resolver.resolveDenySet || !resolver.resolveMember || !resolver.resolveMemberHistoric)
          throw new Error('Missing member resolver')
        if (warm) await resolver.resolveDenySet(did)
        await expect(
          resolver.resolveMemberHistoric({
            subject: did,
            member: { did: peer.longForm, gen: 0, add: member.add },
          }),
        ).rejects.toThrow()
      }
    })
  }
}
