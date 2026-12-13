import { digestOf } from './canonical.js'
import type { SignedEvent } from './events.js'
import { type FoldResult, foldLog, type KeyState } from './fold.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import { isControllerLog } from './log.js'
import { snapshotLog, unchangedEntries } from './log-snapshot.js'

function required<TValue>(items: ReadonlyArray<TValue>, index: number, what: string): TValue {
  const item = items[index]
  if (item === undefined) {
    throw new Error(`supersede: ${what}`)
  }
  return item
}

export type Duplicity = {
  gen: number
  seq: number
  digests: [string, string]
}

export type ResolveFailure = 'duplicity' | 'no-valid-branch'

export type ResolveResult =
  | { ok: true; winner: Array<SignedEvent>; superseded: number }
  | { ok: false; failure: ResolveFailure; duplicity: Duplicity }

const NO_POSITION: Duplicity = { gen: -1, seq: -1, digests: ['', ''] }

type FoldedBranch = {
  branch: Array<SignedEvent>
  states: Array<KeyState>
  spine: Array<number>
}

function headState({ states }: FoldedBranch): KeyState {
  return required(states, states.length - 1, 'folded branch has no state')
}

function spineDigest(folded: FoldedBranch, j: number): string {
  const index = required(folded.spine, j, 'spine index out of range')
  return required(folded.states, index, 'spine points past folded state').digest
}

function branchFrom(branch: Array<SignedEvent>, result: FoldResult): FoldedBranch | undefined {
  if (!result.ok) {
    return undefined
  }
  const { states } = result
  const spine = [0]
  for (let i = 1; i < states.length; i++) {
    if (required(states, i, 'state gap').digest !== required(states, i - 1, 'state gap').digest) {
      spine.push(i)
    }
  }
  return { branch, states, spine }
}

function preferred(candidate: FoldedBranch, incumbent: FoldedBranch): boolean {
  if (candidate.branch.length !== incumbent.branch.length) {
    return candidate.branch.length < incumbent.branch.length
  }
  return (
    digestOf(required(candidate.branch, candidate.branch.length - 1, 'empty branch').event) <
    digestOf(required(incumbent.branch, incumbent.branch.length - 1, 'empty branch').event)
  )
}

function commonSpine(a: FoldedBranch, b: FoldedBranch): number {
  const shortest = Math.min(a.spine.length, b.spine.length)
  let j = 0
  while (j < shortest && spineDigest(a, j) === spineDigest(b, j)) {
    j++
  }
  return j
}

type Resolution =
  | { ok: true; winner: FoldedBranch }
  | { ok: false; failure: ResolveFailure; duplicity: Duplicity }

function resolveContenders(contenders: Array<FoldedBranch>): Resolution {
  let group = contenders

  while (group.length > 1) {
    const pivot = required(group, 0, 'empty contender group')
    let divergence = pivot.spine.length
    for (const folded of group.slice(1)) {
      divergence = Math.min(divergence, commonSpine(pivot, folded))
    }

    const extended = group.filter(({ spine }) => spine.length > divergence)
    if (extended.length === 0) {
      break
    }
    if (extended.length < group.length) {
      group = extended
      continue
    }

    const digests = [...new Set(group.map((folded) => spineDigest(folded, divergence)))].sort()
    const firstDigest = required(digests, 0, 'no diverging digests')
    const secondDigest = required(digests, 1, 'duplicity needs two digests')
    const reporter = group.find(
      (folded) => spineDigest(folded, divergence) === firstDigest,
    ) as FoldedBranch
    const at = required(
      reporter.states,
      required(reporter.spine, divergence, 'spine index out of range'),
      'divergence points past folded state',
    )
    return {
      ok: false,
      failure: 'duplicity',
      duplicity: { gen: at.gen, seq: at.seq, digests: [firstDigest, secondDigest] },
    }
  }

  return { ok: true, winner: required(group, 0, 'empty contender group') }
}

export type ResolveBranchesParams = {
  did: string
  chains: Array<Array<SignedEvent>>
} & ControllerFoldOptions

export async function resolveBranches({
  chains,
  did,
  ...options
}: ResolveBranchesParams): Promise<ResolveResult> {
  const originals = chains.slice()
  const snapshots = chains.map((chain) => snapshotLog({ chain, events: [] }).chain)
  const valid: Array<FoldedBranch> = []
  for (const branch of snapshots) {
    const folded = branchFrom(
      branch,
      await foldLog({ ...options, did, input: { chain: branch, events: [] } }),
    )
    if (folded != null) {
      valid.push(folded)
    }
  }
  const result = selectWinner(valid)
  if (result.ok) {
    const original = originals[snapshots.indexOf(result.winner)]
    if (
      original !== undefined &&
      isControllerLog({ chain: original, events: [] }) &&
      unchangedEntries(result.winner, original)
    ) {
      return { ...result, winner: original }
    }
  }
  return result
}

function selectWinner(valid: Array<FoldedBranch>): ResolveResult {
  if (valid.length === 0) {
    return { ok: false, failure: 'no-valid-branch', duplicity: NO_POSITION }
  }

  const byHead = new Map<string, FoldedBranch>()
  for (const folded of valid) {
    const digest = headState(folded).digest
    const kept = byHead.get(digest)
    if (kept == null || preferred(folded, kept)) {
      byHead.set(digest, folded)
    }
  }
  const distinct = [...byHead.values()]

  const topGen = Math.max(...distinct.map((folded) => headState(folded).gen))
  const original = new Map<FoldedBranch, FoldedBranch>()
  const contenders = distinct
    .filter((folded) => headState(folded).gen === topGen)
    .map((folded) => {
      const start = folded.spine.findIndex(
        (index) => required(folded.states, index, 'spine points past folded state').gen === topGen,
      )
      const trimmed = { ...folded, spine: folded.spine.slice(start) }
      original.set(trimmed, folded)
      return trimmed
    })
  const resolved = resolveContenders(contenders)
  if (!resolved.ok) {
    return resolved
  }

  const winner = original.get(resolved.winner) ?? resolved.winner
  const kept = new Set(winner.spine.map((_, j) => spineDigest(winner, j)))
  let superseded = 0
  for (const loser of distinct) {
    if (loser !== winner) {
      for (let j = 0; j < loser.spine.length; j++) {
        if (!kept.has(spineDigest(loser, j))) superseded++
      }
    }
  }
  return { ok: true, winner: winner.branch, superseded }
}
