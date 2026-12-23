import { nobleCrypto } from '@kokuin/crypto'
import type { CryptoOptions, MethodRegistry, YieldOptions } from '@kokuin/token'
import { CodedError } from '@sozai/error'
import type { HLCTimestamp } from '@sozai/hlc'

import { parseBoundedHLC } from './clock.js'
import type { RecordDecision } from './decision.js'
import { RecordErrors } from './error-registry.js'
import { settleLimited } from './limit.js'
import { createRecordVerifier, type VerifiedRecordOp, verifySignedRecord } from './op.js'
import { compareRecordOps, type EqualVersionDecision, type MergePolicy } from './policy.js'
import {
  type RecordKey,
  recordPayloadMatches,
  recordSignerKey,
  type SignedRecord,
  snapshotRecord,
} from './record.js'
import {
  getRecordDecisions,
  type RecordDecisionMap,
  type RecordLockKey,
  type RecordStoreAdapter,
  recordKeyText,
} from './store.js'

export type RecordTypeGraphErrorParams = { message: string }
export type RecordContentRefusalErrorParams = { message: string }
type RefusedCandidateParams = { candidate: Candidate; options: ErrorOptions }
type PrefetchSnapshotsParams = {
  keys: ReadonlyArray<RecordKey>
  ctx: ChunkContext
  known: RecordDecisionMap
  knownKeys: ReadonlySet<string>
}
type IsDependencyUnsatisfiedParams = {
  dependency: RecordDependency
  tx: RecordStoreAdapter
  opKind: string
  methods?: MethodRegistry
} & CryptoOptions &
  YieldOptions
type IsDependencyUnsatisfiedByParams = {
  dependency: RecordDependency
  stored: RecordDecision | null
  opKind: string
  methods?: MethodRegistry
} & CryptoOptions &
  YieldOptions

export type RecordRequester = { peerDID: string; controllerDID: string | null }

export type VisibilityContext = CryptoOptions &
  YieldOptions & {
    requester: RecordRequester
    opKind: string
    transportContext?: unknown
    proofs: ReadonlyArray<SignedRecord>
    store: RecordStoreAdapter
    authorizeProof: (params: VisibilityContextAuthorizeProofParams) => Promise<boolean>
    currentKeyVersion: (params: VisibilityContextCurrentKeyVersionParams) => Promise<number | null>
    isGroupMember: (params: VisibilityContextIsGroupMemberParams) => Promise<boolean>
    holderTypes: ReadonlyMap<string, RecordTypeDefinition>
    methods?: MethodRegistry
  }

export type RecordReceiveContext = CryptoOptions &
  YieldOptions & {
    transportContext?: unknown
  }

export type RecordAuthorizeContext = RecordReceiveContext & {
  record: SignedRecord
  stored: SignedRecord | null
  store: RecordStoreAdapter
  decision?: (key: RecordKey) => Promise<RecordDecision | null>
  resolveController: (did: string) => Promise<string | null>
  verifyCapability: (params: RecordAuthorizeContextVerifyCapabilityParams) => Promise<boolean>
}

export type RecordDependency = RecordKey & {
  satisfiedBy?: (stored: VerifiedRecordOp) => boolean | Promise<boolean>
}

export type RecordTypeDefinition = {
  type: string
  policy: MergePolicy
  dependsOn: ReadonlyArray<string>
  authorize(params: RecordTypeDefinitionAuthorizeParams): Promise<boolean>
  precheck?: (params: RecordTypeDefinitionPrecheckParams) => Promise<boolean>
  visibleTo?: (params: RecordTypeDefinitionVisibleToParams) => Promise<boolean>
  dependencies(params: RecordTypeDefinitionDependenciesParams): ReadonlyArray<RecordDependency>
  onEqual?: (params: RecordTypeDefinitionOnEqualParams) => EqualVersionDecision
  afterApply?: (params: RecordTypeDefinitionAfterApplyParams) => Promise<void>
  afterAuthorize?: (params: RecordTypeDefinitionAfterAuthorizeParams) => Promise<void>
  lockKeys?: (
    params: RecordTypeDefinitionLockKeysParams,
  ) => ReadonlyArray<RecordLockKey> | Promise<ReadonlyArray<RecordLockKey>>
}

export type RecordConflict = {
  record: SignedRecord
  storedOpHash: string
  incomingOpHash: string
  forked: boolean
}

export type ApplyResult = {
  applied: number
  parked: Array<SignedRecord>
  rejected: Array<{ record: SignedRecord; reason: string }>
  conflicts: Array<RecordConflict>
}

export type ApplyRecordChunkParams = RecordReceiveContext & {
  opKind: string
  records: ReadonlyArray<SignedRecord>
  store: RecordStoreAdapter
  types: ReadonlyMap<string, RecordTypeDefinition>
  nowMS: number
  maxDriftMS: number
  receiveClock: (stamp: HLCTimestamp) => void
  methods?: MethodRegistry
  resolveController: (did: string) => Promise<string | null>
  verifyCapability: (params: ApplyRecordChunkParamsVerifyCapabilityParams) => Promise<boolean>
}

export class RecordTypeGraphError extends Error {
  constructor({ message }: RecordTypeGraphErrorParams) {
    super(message)
    this.name = 'RecordTypeGraphError'
  }
}

export class RecordSourceChangedError extends CodedError {
  constructor() {
    super(
      RecordErrors.params('RECORD_SOURCE_CHANGED', {
        message: 'Record source changed while acquiring locks',
      }),
    )
    this.name = 'RecordSourceChangedError'
  }
}

export class RecordContentRefusalError extends CodedError {
  constructor({ message }: RecordContentRefusalErrorParams) {
    super(RecordErrors.params('RECORD_CONTENT_REFUSED', { message }))
    this.name = 'RecordContentRefusalError'
  }
}

function rankTypes(types: ReadonlyMap<string, RecordTypeDefinition>): Map<string, number> {
  const ranks = new Map<string, number>()
  const visiting = new Set<string>()
  const visit = (type: string): void => {
    if (ranks.has(type)) {
      return
    }
    const definition = types.get(type)
    if (definition === undefined) {
      throw new RecordTypeGraphError({ message: `Record type ${type} is not registered` })
    }
    if (visiting.has(type)) {
      throw new RecordTypeGraphError({ message: `Record type ${type} depends on itself` })
    }
    visiting.add(type)
    for (const dependency of definition.dependsOn) {
      visit(dependency)
    }
    visiting.delete(type)
    ranks.set(type, ranks.size)
  }
  for (const type of types.keys()) {
    visit(type)
  }
  return ranks
}

type Candidate = {
  record: SignedRecord
  op: VerifiedRecordOp
  stamp: HLCTimestamp
  definition: RecordTypeDefinition
}

type DependencyLists = Map<Candidate, ReadonlyArray<RecordDependency>>

type ProcessedChunk = {
  applied: Array<Candidate>
  conflicts: Array<RecordConflict>
  refused: ApplyResult['rejected']
  parked: Array<Candidate>
}

type Outcome =
  | { status: 'applied' | 'noop' | 'parked'; conflict?: RecordConflict }
  | { status: 'rejected'; reason: string }

type ChunkContext = RecordReceiveContext & {
  opKind: string
  tx: RecordStoreAdapter
  resolveController: ApplyRecordChunkParams['resolveController']
  verifyCapability: ApplyRecordChunkParams['verifyCapability']
  methods?: MethodRegistry
  decisions: Map<string, DecisionSnapshot>
  dependencies: DependencyLists
  verify: (record: SignedRecord) => Promise<VerifiedRecordOp | null>
  prefetchError?: unknown
}

type DecisionSnapshot = {
  decision: RecordDecision | null
  verified: Array<{ copy: SignedRecord; op: VerifiedRecordOp | null }>
  checkedPrior: boolean
}

async function snapshotOf(
  decision: RecordDecision | null,
  ctx: ChunkContext,
): Promise<DecisionSnapshot> {
  const verified = await Promise.all(
    (decision?.copies ?? []).map(async (copy) => {
      return {
        copy,
        op: await ctx.verify(copy),
      }
    }),
  )
  return { decision, verified, checkedPrior: false }
}

async function decisionSnapshot(key: RecordKey, ctx: ChunkContext): Promise<DecisionSnapshot> {
  const id = recordKeyText(key)
  const cached = ctx.decisions.get(id)
  if (cached !== undefined) return cached
  let decision: RecordDecision | null
  try {
    decision = await ctx.tx.get(key)
  } catch (error) {
    throw ctx.prefetchError ?? error
  }
  const snapshot = await snapshotOf(decision, ctx)
  ctx.decisions.set(id, snapshot)
  return snapshot
}

async function prefetchSnapshots({
  keys,
  ctx,
  known,
  knownKeys,
}: PrefetchSnapshotsParams): Promise<void> {
  const missing = new Map<string, RecordKey>()
  for (const key of keys) {
    const id = recordKeyText(key)
    if (!ctx.decisions.has(id) && !knownKeys.has(id)) missing.set(id, key)
  }
  let loaded: RecordDecisionMap = new Map()
  try {
    loaded = await getRecordDecisions({ store: ctx.tx, keys: [...missing.values()] })
  } catch (error) {
    ctx.prefetchError = error
    missing.clear()
  }
  const ids = [...new Set([...knownKeys, ...missing.keys()])].filter((id) => !ctx.decisions.has(id))
  const snapshots = await Promise.all(
    ids.map((id) => snapshotOf((knownKeys.has(id) ? known : loaded).get(id) ?? null, ctx)),
  )
  for (const [index, id] of ids.entries()) {
    const snapshot = snapshots[index]
    if (snapshot !== undefined) ctx.decisions.set(id, snapshot)
  }
}

function currentDecision(snapshot: DecisionSnapshot): RecordDecision | null {
  if (snapshot.decision === null) return null
  return { ...snapshot.decision, copies: snapshot.verified.map(({ copy }) => copy) }
}

function rememberCopy(
  snapshot: DecisionSnapshot,
  record: SignedRecord,
  op: VerifiedRecordOp,
): void {
  const decision = snapshot.decision
  const signer = recordSignerKey({ issuer: op.issuer, opJWT: record.opJWT })
  const retained = snapshot.verified.filter(({ copy, op: previous }) => {
    if (previous === null || signer === null) return true
    return (
      recordSignerKey({ issuer: previous.issuer, opJWT: copy.opJWT }) !== signer ||
      copy.opHash < record.opHash
    )
  })
  if (
    signer !== null &&
    retained.some(({ copy, op: previous }) => {
      return (
        previous !== null &&
        recordSignerKey({ issuer: previous.issuer, opJWT: copy.opJWT }) === signer &&
        copy.opHash <= record.opHash
      )
    })
  )
    return
  snapshot.verified = [...retained, { copy: record, op }]
  snapshot.decision = {
    key: { type: record.type, owner: record.owner, id: record.id },
    decisionHLC: typeof op.claim.meta.version === 'string' ? op.claim.meta.version : op.claim.hlc,
    contentDigest: op.contentDigest,
    copies: snapshot.verified.map(({ copy }) => copy),
  }
  if (decision === null) snapshot.checkedPrior = true
}

export async function isDependencyUnsatisfied({
  dependency,
  tx,
  opKind,
  methods,
  ...options
}: IsDependencyUnsatisfiedParams): Promise<boolean> {
  return await isDependencyUnsatisfiedBy({
    ...options,
    dependency,
    stored: await tx.get(dependency),
    opKind,
    methods,
  })
}

export async function isDependencyUnsatisfiedBy({
  dependency,
  stored,
  opKind,
  methods,
  ...options
}: IsDependencyUnsatisfiedByParams): Promise<boolean> {
  if (stored === null || stored.key.owner !== dependency.owner) return true
  const results = await Promise.allSettled(
    stored.copies.map((copy) => {
      return verifySignedRecord({
        ...options,
        record: copy,
        opKind,
        methods,
      })
    }),
  )
  const ops = results.map((result) => {
    if (result.status === 'rejected') throw result.reason
    return result.value
  })
  return !(await anyOpSatisfies(dependency, ops))
}

async function anyOpSatisfies(
  dependency: RecordDependency,
  ops: Array<VerifiedRecordOp | null>,
): Promise<boolean> {
  for (const op of ops) {
    if (
      op?.claim.type === dependency.type &&
      op.claim.owner === dependency.owner &&
      op.claim.id === dependency.id &&
      (await (dependency.satisfiedBy?.(op) ?? true))
    ) {
      return true
    }
  }
  return false
}

async function isParked(candidate: Candidate, ctx: ChunkContext): Promise<boolean> {
  const dependencies =
    ctx.dependencies.get(candidate) ??
    candidate.definition.dependencies({
      record: snapshotRecord(candidate.record),
      op: candidate.op,
    })
  for (const dependency of dependencies) {
    const snapshot = await decisionSnapshot(dependency, ctx)
    const stored = currentDecision(snapshot)
    const satisfied =
      stored !== null &&
      stored.key.owner === dependency.owner &&
      (await anyOpSatisfies(
        dependency,
        snapshot.verified.map(({ op }) => op),
      ))
    if (!satisfied) {
      return true
    }
  }
  return false
}

async function applyCandidate(candidate: Candidate, ctx: ChunkContext): Promise<Outcome> {
  const { record, op, definition } = candidate
  const { tx } = ctx
  let payloadCheck: Promise<boolean> | undefined
  const payloadMatches = () =>
    (payloadCheck ??= recordPayloadMatches({ ...ctx, record, claim: op.claim }))
  const key: RecordKey = { type: op.claim.type, owner: op.claim.owner, id: op.claim.id }
  const snapshot = await decisionSnapshot(key, ctx)
  const storedDecision = snapshot.decision
  if (storedDecision?.copies.some((copy) => copy.opHash === record.opHash)) {
    return { status: 'noop' }
  }
  if (await isParked(candidate, ctx)) {
    return { status: 'parked' }
  }
  const storedRecord = storedDecision?.copies[0] ?? null
  const storedOp = storedRecord === null ? null : (snapshot.verified[0]?.op ?? null)
  const stored = storedOp === null ? null : storedRecord

  if (
    storedOp !== null &&
    definition.policy.kind !== 'immutable' &&
    op.claim.owner !== storedOp.claim.owner
  ) {
    return { status: 'rejected', reason: 'owner' }
  }
  const decision = async (dependency: RecordKey) => {
    const held = currentDecision(await decisionSnapshot(dependency, ctx))
    return held === null
      ? null
      : { ...held, key: { ...held.key }, copies: held.copies.map(snapshotRecord) }
  }
  const authorized = await definition.authorize({
    op,
    ctx: {
      record: snapshotRecord(record),
      stored: stored === null ? null : snapshotRecord(stored),
      store: tx,
      decision,
      crypto: ctx.crypto,
      yield: ctx.yield,
      transportContext: ctx.transportContext,
      resolveController: ctx.resolveController,
      verifyCapability: ctx.verifyCapability,
    },
  })
  if (!authorized) {
    return { status: 'rejected', reason: 'unauthorized' }
  }

  if (definition.afterAuthorize !== undefined) {
    if (!(await payloadMatches())) {
      return { status: 'rejected', reason: 'digest' }
    }
    await definition.afterAuthorize({ record: snapshotRecord(record), store: tx })
  }

  if (
    storedDecision !== null &&
    storedDecision !== undefined &&
    storedDecision.contentDigest === op.contentDigest &&
    storedDecision.decisionHLC ===
      (typeof op.claim.meta.version === 'string' ? op.claim.meta.version : op.claim.hlc)
  ) {
    if (!(await payloadMatches())) return { status: 'rejected', reason: 'digest' }
    await tx.putCopy(record)
    if (!snapshot.checkedPrior)
      for (const { copy, op: previous } of snapshot.verified) {
        if (
          previous !== null &&
          previous.issuer !== op.issuer &&
          !(await definition.authorize({
            op: previous,
            ctx: {
              record: snapshotRecord(copy),
              stored: snapshotRecord(record),
              store: tx,
              decision,
              crypto: ctx.crypto,
              yield: ctx.yield,
              transportContext: ctx.transportContext,
              resolveController: ctx.resolveController,
              verifyCapability: ctx.verifyCapability,
            },
          }))
        ) {
          await tx.pruneCopy({ key, signerDID: previous.issuer })
          snapshot.verified = snapshot.verified.filter(
            ({ op: held }) => held?.issuer !== previous.issuer,
          )
        }
      }
    snapshot.checkedPrior = true
    rememberCopy(snapshot, record, op)
    return { status: 'applied' }
  }

  const merge = compareRecordOps({
    incoming: op,
    stored: storedOp,
    policy: definition.policy,
    onEqual: definition.onEqual,
  })
  if (merge.status === 'reject') {
    return { status: 'rejected', reason: merge.reason ?? 'policy' }
  }
  const conflict: RecordConflict | undefined =
    merge.conflict === undefined
      ? undefined
      : { record, ...merge.conflict, forked: merge.status === 'fork' }
  const wins =
    merge.status === 'apply' ||
    (merge.status === 'fork' && storedOp !== null && op.contentDigest > storedOp.contentDigest)
  if (!wins) {
    return { status: 'noop', conflict }
  }

  if (!(await payloadMatches())) {
    return { status: 'rejected', reason: 'digest' }
  }
  await tx.putCopy(record)
  snapshot.decision = null
  snapshot.verified = []
  rememberCopy(snapshot, record, op)
  await definition.afterApply?.({ record: snapshotRecord(record), store: tx })
  return { status: 'applied', conflict }
}

class RefusedCandidate extends Error {
  #candidate: Candidate

  constructor({ candidate, options }: RefusedCandidateParams) {
    super('Record content refused', options)
    this.name = 'RefusedCandidate'
    this.#candidate = candidate
  }

  get candidate(): Candidate {
    return this.#candidate
  }
}

export async function applyRecordChunk(input: ApplyRecordChunkParams): Promise<ApplyResult> {
  const params = {
    ...input,
    crypto: input.crypto ?? nobleCrypto,
    methods: input.methods?.map((method) => {
      return {
        ...method,
        method: method.method,
        resolve: method.resolve.bind(method),
        resolveHistoric: method.resolveHistoric?.bind(method),
      }
    }),
  }
  const { store, types, nowMS, maxDriftMS, receiveClock } = params
  const records = params.records.map(snapshotRecord)
  const ranks = rankTypes(types)
  const verify = createRecordVerifier({
    opKind: params.opKind,
    methods: params.methods,
    crypto: params?.crypto,
    yield: params.yield,
  })
  const rejected: ApplyResult['rejected'] = []
  const candidates: Array<Candidate> = []
  const refusedReplays: Array<SignedRecord> = []
  const screened = records.map((record) => {
    const stamp = parseBoundedHLC({ hlc: record.hlc, nowMS, maxDriftMS })
    const definition = stamp === null ? undefined : types.get(record.type)
    return {
      record,
      stamp,
      definition,
      verifying: definition === undefined ? null : verify(record),
    }
  })
  const verified = await Promise.allSettled(screened.map(({ verifying }) => verifying))
  for (const [index, { record, stamp, definition, verifying }] of screened.entries()) {
    if (stamp === null) {
      rejected.push({ record, reason: 'clock' })
      continue
    }
    if (definition === undefined || verifying === null) {
      rejected.push({ record, reason: 'unknown-type' })
      continue
    }
    const result = verified[index]
    if (result?.status === 'rejected') throw result.reason
    const op = result?.value ?? null
    if (op === null) {
      rejected.push({ record, reason: 'signature' })
      continue
    }
    try {
      if (
        definition.precheck !== undefined &&
        !(await definition.precheck({ op, record: snapshotRecord(record) }))
      ) {
        refusedReplays.push(record)
        rejected.push({ record, reason: 'unauthorized' })
        continue
      }
    } catch (error) {
      if (!(error instanceof RecordContentRefusalError) || store.isTransaction === true) throw error
      rejected.push({ record, reason: 'content-refused' })
      continue
    }
    candidates.push({ record, op, stamp, definition })
  }
  if (refusedReplays.length > 0) {
    const stored = await getRecordDecisions({ store, keys: refusedReplays })
    const replays = new Set(
      refusedReplays.filter((record) => {
        return stored
          .get(recordKeyText(record))
          ?.copies.some((copy) => copy.opHash === record.opHash)
      }),
    )
    if (replays.size > 0) {
      const kept = rejected.filter((entry) => !replays.has(entry.record))
      rejected.splice(0, rejected.length, ...kept)
    }
  }
  candidates.sort((left, right) => {
    return (ranks.get(left.record.type) as number) - (ranks.get(right.record.type) as number)
  })

  let outcome: ProcessedChunk | undefined
  async function processChunk(active: ReadonlyArray<Candidate>): Promise<ProcessedChunk> {
    const expected = new Map<Candidate, Array<RecordLockKey>>()
    const allKeys = new Map<string, RecordLockKey>()
    const controllers = new Map<string, Promise<string | null>>()
    const prefetched = await getRecordDecisions({
      store,
      keys: active.map((candidate) => candidate.record),
    })
    const verifiedStored = new Map<string, Promise<void>>()
    const prefetchController = async (did: string): Promise<void> => {
      let resolving = controllers.get(did)
      if (resolving === undefined) {
        resolving = params.resolveController(did)
        controllers.set(did, resolving)
      }
      await resolving
    }
    const verifyStored = async (id: string): Promise<void> => {
      await Promise.all(
        (prefetched.get(id)?.copies ?? []).map(async (copy) => {
          const op = await verify(copy)
          if (op !== null && op.issuer !== op.claim.owner) await prefetchController(op.issuer)
        }),
      )
    }
    const reads = await settleLimited(active, async (candidate) => {
      if (candidate.op.issuer !== candidate.op.claim.owner) {
        await prefetchController(candidate.op.issuer)
      }
      const id = recordKeyText(candidate.record)
      let storedChecked = verifiedStored.get(id)
      if (storedChecked === undefined) {
        storedChecked = verifyStored(id)
        verifiedStored.set(id, storedChecked)
      }
      await storedChecked
    })
    for (const [index, candidate] of active.entries()) {
      const read = reads[index]
      if (read?.status === 'rejected') throw read.reason
      const hook = candidate.definition.lockKeys
      if (hook === undefined) continue
      const stored = prefetched.get(recordKeyText(candidate.record)) ?? null
      const keys = [
        ...new Map(
          (
            await hook({
              incoming: snapshotRecord(candidate.record),
              stored:
                stored === null
                  ? null
                  : {
                      ...stored,
                      key: { ...stored.key },
                      copies: stored.copies.map(snapshotRecord),
                    },
            })
          ).map((key) => [JSON.stringify([key.type, key.key]), key]),
        ).values(),
      ].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
      expected.set(candidate, keys)
      for (const key of keys) allKeys.set(JSON.stringify([key.type, key.key]), key)
    }
    return await store.transaction(async (tx) => {
      const ownsTransaction = store.isTransaction !== true
      const transactionYield = ownsTransaction ? false : params.yield
      if (allKeys.size > 0 && tx.lock === undefined) {
        throw new Error('Record store does not support transaction key locks')
      }
      if (allKeys.size > 0)
        await tx.lock?.(
          [...allKeys.values()].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
        )
      const checked = await getRecordDecisions({
        store: tx,
        keys: [...expected.keys()].map((candidate) => candidate.record),
      })
      for (const [candidate, keys] of expected) {
        const stored = checked.get(recordKeyText(candidate.record)) ?? null
        const current = [
          ...new Map(
            (
              (await candidate.definition.lockKeys?.({
                incoming: snapshotRecord(candidate.record),
                stored:
                  stored === null
                    ? null
                    : {
                        ...stored,
                        key: { ...stored.key },
                        copies: stored.copies.map(snapshotRecord),
                      },
              })) ?? []
            ).map((key) => [JSON.stringify([key.type, key.key]), key]),
          ).keys(),
        ].sort()
        const original = keys.map((key) => JSON.stringify([key.type, key.key])).sort()
        if (
          current.length !== original.length ||
          current.some((key, index) => key !== original[index])
        ) {
          throw new RecordSourceChangedError()
        }
      }
      const ctx: ChunkContext = {
        tx,
        opKind: params.opKind,
        crypto: params.crypto,
        yield: transactionYield,
        transportContext: params.transportContext,
        resolveController: async (did) => {
          return await (controllers.get(did) ?? params.resolveController(did))
        },
        verifyCapability:
          transactionYield === undefined
            ? params.verifyCapability
            : (options) =>
                params.verifyCapability({
                  ...options,
                  yield: ownsTransaction ? false : (options.yield ?? transactionYield),
                }),
        methods: params.methods,
        decisions: new Map(),
        dependencies: new Map(
          active.map((candidate) => {
            return [
              candidate,
              candidate.definition.dependencies({
                record: snapshotRecord(candidate.record),
                op: candidate.op,
              }),
            ]
          }),
        ),
        verify: createRecordVerifier({
          opKind: params.opKind,
          methods: params.methods,
          crypto: params?.crypto,
          yield: transactionYield,
        }),
      }
      await prefetchSnapshots({
        keys: active.flatMap((candidate) => {
          return [candidate.record, ...(ctx.dependencies.get(candidate) ?? [])]
        }),
        ctx,
        known: checked,
        knownKeys: new Set(
          [...expected.keys()].map((candidate) => recordKeyText(candidate.record)),
        ),
      })
      const applied: Array<Candidate> = []
      const conflicts: Array<RecordConflict> = []
      const refused: ApplyResult['rejected'] = []
      let pending = [...active]
      for (;;) {
        const parked: Array<Candidate> = []
        const appliedBefore = applied.length
        for (const candidate of pending) {
          let result: Outcome
          try {
            result = await applyCandidate(candidate, ctx)
          } catch (error) {
            if (error instanceof RecordContentRefusalError)
              // biome-ignore lint/style/useErrorCause: the params object forwards options.cause.
              throw new RefusedCandidate({ candidate, options: { cause: error } })
            throw error
          }
          if (result.status === 'rejected') {
            refused.push({ record: candidate.record, reason: result.reason })
            continue
          }
          if (result.conflict !== undefined) {
            conflicts.push(result.conflict)
          }
          if (result.status === 'applied') {
            applied.push(candidate)
          } else if (result.status === 'parked') {
            parked.push(candidate)
          }
        }
        if (parked.length === 0 || applied.length === appliedBefore) {
          return { applied, conflicts, refused, parked }
        }
        pending = parked
      }
    })
  }
  let active = [...candidates]
  const contentRefused: ApplyResult['rejected'] = []
  let sourceRetries = 0
  for (let attempt = 0; attempt < candidates.length + 5; attempt += 1) {
    try {
      outcome = await processChunk(active)
      break
    } catch (error) {
      if (error instanceof RefusedCandidate && store.isTransaction === true) {
        throw error.cause
      }
      if (error instanceof RefusedCandidate && store.isTransaction !== true) {
        contentRefused.push({ record: error.candidate.record, reason: 'content-refused' })
        active = active.filter((candidate) => candidate !== error.candidate)
        continue
      }
      if (!(error instanceof RecordSourceChangedError) || store.isTransaction === true) throw error
      sourceRetries += 1
      if (sourceRetries >= 5) throw error
    }
  }
  if (outcome === undefined) throw new RecordSourceChangedError()

  for (const candidate of outcome.applied) {
    receiveClock(candidate.stamp)
  }
  return {
    applied: outcome.applied.length,
    parked: outcome.parked.map((candidate) => candidate.record),
    rejected: [...rejected, ...contentRefused, ...outcome.refused],
    conflicts: outcome.conflicts,
  }
}

export type ApplyRecordChunkParamsVerifyCapabilityParams = YieldOptions & {
  tokens: ReadonlyArray<string>
  owner: string
  issuer: string
}

export type RecordAuthorizeContextVerifyCapabilityParams = YieldOptions & {
  tokens: ReadonlyArray<string>
  owner: string
  issuer: string
}

export type RecordTypeDefinitionAuthorizeParams = {
  op: VerifiedRecordOp
  ctx: RecordAuthorizeContext
}

export type RecordTypeDefinitionPrecheckParams = { op: VerifiedRecordOp; record: SignedRecord }

export type RecordTypeDefinitionVisibleToParams = { record: SignedRecord; ctx: VisibilityContext }

export type RecordTypeDefinitionDependenciesParams = { record: SignedRecord; op: VerifiedRecordOp }

export type RecordTypeDefinitionOnEqualParams = {
  incoming: VerifiedRecordOp
  stored: VerifiedRecordOp
}

export type RecordTypeDefinitionAfterApplyParams = {
  record: SignedRecord
  store: RecordStoreAdapter
}

export type RecordTypeDefinitionAfterAuthorizeParams = {
  record: SignedRecord
  store: RecordStoreAdapter
}

export type RecordTypeDefinitionLockKeysParams = {
  incoming: SignedRecord
  stored: RecordDecision | null
}

export type VisibilityContextAuthorizeProofParams = {
  record: SignedRecord
  stored: SignedRecord | null
}

export type VisibilityContextCurrentKeyVersionParams = { owner: string; keyID: string }

export type VisibilityContextIsGroupMemberParams = { groupID: string; did: string }
