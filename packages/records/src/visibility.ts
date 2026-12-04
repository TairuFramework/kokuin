import { normalizeDID } from '@kokuin/token'

import {
  isDependencyUnsatisfiedBy,
  type RecordTypeDefinition,
  type RecordTypeDefinitionVisibleToParams,
  type VisibilityContext,
} from './apply.js'
import { settleLimited } from './limit.js'
import { type VerifiedRecordOp, verifySignedRecord } from './op.js'
import { compareRecordOps } from './policy.js'
import {
  captureMethods,
  captureOptions,
  guardedProvider,
  ProviderFailure,
} from './provider-options.js'
import {
  type RecordClaim,
  recordPayloadMatches,
  type SignedRecord,
  snapshotRecord,
} from './record.js'
import { getRecordDecisions, recordKeyText } from './store.js'

export type VisibilityRule = 'ownerDevices' | 'recipient' | 'keyHolder' | 'sharedWith'

function normalizedOrNull(did: string | null): string | null {
  if (typeof did !== 'string') {
    return null
  }
  try {
    return normalizeDID(did)
  } catch {
    return null
  }
}

function namesDID(value: unknown, did: string | null): boolean {
  const target = normalizedOrNull(did)
  return typeof value === 'string' && target !== null && normalizedOrNull(value) === target
}

function stringsIn(value: unknown): Array<string> {
  return Array.isArray(value)
    ? value.filter((member): member is string => typeof member === 'string')
    : []
}

function isKeyVersion(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0
}

type Holding = { keyID: string; owner: string }

type HoldingIndex = {
  records?: Promise<Array<SignedRecord>>
  checks: Array<Promise<Holding | null>>
  held: Set<string>
}

const holdingIndexes = new WeakMap<VisibilityContext, HoldingIndex>()

function holdingID(owner: string, keyID: string): string {
  return JSON.stringify([owner, keyID])
}

function storedRowAdmits(
  proof: VerifiedRecordOp,
  stored: VerifiedRecordOp | null,
  definition: RecordTypeDefinition,
): boolean {
  if (stored === null) {
    return true
  }
  if (stored.claim.owner !== proof.claim.owner || stored.claim.deleted) {
    return false
  }
  if (stored.opHash === proof.opHash) {
    return true
  }
  if (stored.contentDigest === proof.contentDigest) {
    return true
  }
  const decision = compareRecordOps({
    incoming: proof,
    stored,
    policy: definition.policy,
    onEqual: definition.onEqual,
  })
  return (
    decision.status === 'apply' ||
    (decision.status === 'fork' && proof.contentDigest > stored.contentDigest)
  )
}

async function heldKey(proof: SignedRecord, ctx: VisibilityContext): Promise<Holding | null> {
  const definition = ctx.holderTypes.get(proof.type)
  if (definition === undefined) {
    return null
  }
  const op = await verifySignedRecord({
    record: proof,
    opKind: ctx.opKind,
    methods: ctx.methods,
    crypto: ctx?.crypto,
    yield: ctx.yield,
  })
  if (
    op === null ||
    op.claim.deleted ||
    !(await recordPayloadMatches({ ...ctx, record: proof, claim: op.claim }))
  ) {
    return null
  }
  const { keyID, keyVersion, recipient } = op.claim.meta
  if (
    typeof keyID !== 'string' ||
    !isKeyVersion(keyVersion) ||
    !namesDID(recipient, ctx.requester.peerDID)
  ) {
    return null
  }
  const current = await ctx.currentKeyVersion({ owner: normalizeDID(op.claim.owner), keyID })
  if (current === null || keyVersion < current) {
    return null
  }
  const storedKey = { type: proof.type, owner: op.claim.owner, id: proof.id }
  const dependencies = definition.dependencies({ record: proof, op })
  const decisions = await getRecordDecisions({
    store: ctx.store,
    keys: [storedKey, ...dependencies],
  })
  const storedDecision = decisions.get(recordKeyText(storedKey)) ?? null
  const storedRecord = storedDecision?.copies[0] ?? null
  const storedOp =
    storedRecord === null
      ? null
      : await verifySignedRecord({
          record: storedRecord,
          opKind: ctx.opKind,
          methods: ctx.methods,
          crypto: ctx?.crypto,
          yield: ctx.yield,
        })
  if (!storedRowAdmits(op, storedOp, definition)) {
    return null
  }
  const unsatisfied = await Promise.all(
    dependencies.map((dependency) => {
      return isDependencyUnsatisfiedBy({
        dependency,
        stored: decisions.get(recordKeyText(dependency)) ?? null,
        opKind: ctx.opKind,
        methods: ctx.methods,
        crypto: ctx?.crypto,
        yield: ctx.yield,
      })
    }),
  )
  if (unsatisfied.includes(true)) {
    return null
  }
  const authorized = await ctx.authorizeProof({
    record: proof,
    stored: storedOp === null ? null : storedRecord,
  })
  return authorized ? { keyID, owner: op.claim.owner } : null
}

export type VerifyHolderProofParams = { proof: SignedRecord; ctx: VisibilityContext }

export async function verifyHolderProof({ ctx, proof }: VerifyHolderProofParams): Promise<boolean> {
  return (await checkedHolding(snapshotRecord(proof), captureContext(ctx))) !== null
}

async function checkedHolding(
  proof: SignedRecord,
  ctx: VisibilityContext,
): Promise<Holding | null> {
  try {
    return await heldKey(snapshotRecord(proof), {
      ...ctx,
      crypto: guardedProvider(ctx.crypto ?? captureOptions().crypto),
    })
  } catch (error) {
    if (error instanceof ProviderFailure) throw error.cause
    return null
  }
}

async function isKeyHolder(claim: RecordClaim, ctx: VisibilityContext): Promise<boolean> {
  const { keyID, keyVersion } = claim.meta
  if (
    typeof keyID !== 'string' ||
    (keyVersion !== undefined && !isKeyVersion(keyVersion)) ||
    ctx.holderTypes.size === 0
  ) {
    return false
  }
  const index = holdingIndexes.get(ctx)
  if (index !== undefined) {
    const wanted = holdingID(claim.owner, keyID)
    if (index.held.has(wanted)) {
      return true
    }
    index.records ??= ctx.store
      .list([...ctx.holderTypes.keys()])
      .then((holdings) => [...holdings.flatMap((decision) => decision.copies), ...ctx.proofs])
    const records = await index.records
    for (const [position, record] of records.entries()) {
      let check = index.checks[position]
      if (check === undefined) {
        check = checkedHolding(record, ctx)
        index.checks[position] = check
      }
      const holding = await check
      if (holding === null) {
        continue
      }
      index.held.add(holdingID(holding.owner, holding.keyID))
      if (holding.keyID === keyID && holding.owner === claim.owner) {
        return true
      }
    }
    return false
  }
  const holdings = await ctx.store.list([...ctx.holderTypes.keys()])
  for (const record of [...holdings.flatMap((decision) => decision.copies), ...ctx.proofs]) {
    const holding = await checkedHolding(record, ctx)
    if (holding !== null && holding.keyID === keyID && holding.owner === claim.owner) {
      return true
    }
  }
  return false
}

async function isShareTarget(claim: RecordClaim, ctx: VisibilityContext): Promise<boolean> {
  const { peerDID, controllerDID } = ctx.requester
  if (
    stringsIn(claim.meta.sharedWith).some(
      (did) => namesDID(did, peerDID) || namesDID(did, controllerDID),
    )
  ) {
    return true
  }
  const members = [normalizedOrNull(peerDID), normalizedOrNull(controllerDID)].filter(
    (did): did is string => did !== null,
  )
  for (const groupID of stringsIn(claim.meta.sharedWithGroups)) {
    for (const did of members) {
      if (await ctx.isGroupMember({ groupID, did })) {
        return true
      }
    }
  }
  return false
}

async function satisfiesRule(
  rule: VisibilityRule,
  claim: RecordClaim,
  ctx: VisibilityContext,
): Promise<boolean> {
  switch (rule) {
    case 'ownerDevices':
      return (
        namesDID(claim.owner, ctx.requester.peerDID) ||
        namesDID(claim.owner, ctx.requester.controllerDID)
      )
    case 'recipient':
      return namesDID(claim.meta.recipient, ctx.requester.peerDID)
    case 'keyHolder':
      return await isKeyHolder(claim, ctx)
    case 'sharedWith':
      return await isShareTarget(claim, ctx)
    default:
      return false
  }
}

export type VisibleToParams = {
  record: SignedRecord
  rules: ReadonlyArray<VisibilityRule>
  ctx: VisibilityContext
}

export async function visibleTo({ ctx, rules, record }: VisibleToParams): Promise<boolean> {
  const captured = captureContext(ctx)
  const fixedRules = [...rules]
  if (rules.length === 0) {
    return false
  }
  const op = await verifySignedRecord({
    record,
    opKind: captured.opKind,
    methods: captured.methods,
    crypto: captured?.crypto,
    yield: captured.yield,
  })
  if (op === null) {
    return false
  }
  for (const rule of fixedRules) {
    if (await satisfiesRule(rule, op.claim, captured)) {
      return true
    }
  }
  return false
}

export function visibilityRules(
  rules: ReadonlyArray<VisibilityRule>,
): (params: RecordTypeDefinitionVisibleToParams) => Promise<boolean> {
  const fixed = [...rules]
  return async ({ record, ctx }) => await visibleTo({ record, rules: fixed, ctx })
}

export type FilterVisibleRecordsParams = {
  records: ReadonlyArray<SignedRecord>
  types: ReadonlyMap<string, RecordTypeDefinition>
  ctx: VisibilityContext
}

export async function filterVisibleRecords({
  ctx,
  types,
  records,
}: FilterVisibleRecordsParams): Promise<Array<SignedRecord>> {
  const owned = records.map(snapshotRecord)
  const captured = captureContext(ctx)
  const versions = new Map<string, Promise<number | null>>()
  const scoped: VisibilityContext = {
    ...captured,
    currentKeyVersion: ({ owner, keyID }) => {
      const id = holdingID(owner, keyID)
      let version = versions.get(id)
      if (version === undefined) {
        version = captured.currentKeyVersion({ owner, keyID })
        versions.set(id, version)
      }
      return version
    },
  }
  ownedContexts.add(scoped)
  holdingIndexes.set(scoped, { checks: [], held: new Set() })
  const admitted = await settleLimited(owned, async (record) => {
    const hook = types.get(record.type)?.visibleTo
    return hook !== undefined && (await hook({ record, ctx: scoped }))
  })
  const visible: Array<SignedRecord> = []
  for (const [index, record] of owned.entries()) {
    const result = admitted[index]
    if (result === undefined) continue
    if (result.status === 'rejected') throw result.reason
    if (result.value) visible.push(record)
  }
  return visible
}

const ownedContexts = new WeakSet<VisibilityContext>()
function captureContext(ctx: VisibilityContext): VisibilityContext {
  if (ownedContexts.has(ctx)) return ctx
  const captured = {
    ...ctx,
    ...captureOptions(ctx),
    methods: captureMethods(ctx.methods),
    requester: { ...ctx.requester },
    proofs: ctx.proofs.map(snapshotRecord),
  }
  ownedContexts.add(captured)
  return captured
}
