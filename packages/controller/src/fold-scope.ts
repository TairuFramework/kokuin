import { type CryptoProvider, nobleCrypto } from '@kokuin/crypto'
import type { CryptoOptions } from '@kokuin/token'

import { digestOf, isCanonicalizable } from './canonical.js'
import {
  type FoldEpochDetail,
  type FoldEpochParams,
  type FoldEpochRefusal,
  foldEpoch,
  foldEpochDetailed,
} from './epoch.js'
import { type FoldLogParams, type FoldResult, foldLog } from './fold.js'
import { MAX_LOG_EVENTS } from './limits.js'
import { isControllerLog } from './log.js'
import { snapshotEntries, snapshotLog } from './log-snapshot.js'

export type ControllerFoldOptions = CryptoOptions & { foldScope?: ControllerFoldScope }

export class ControllerFoldScope {
  #epochs = new WeakMap<CryptoProvider, Map<string, Promise<FoldEpochDetail | FoldEpochRefusal>>>()
  #folds = new WeakMap<CryptoProvider, Map<string, Promise<FoldResult>>>()

  async fold({ did, input, crypto = nobleCrypto }: FoldLogParams): Promise<FoldResult> {
    if (!isControllerLog(input) || input.events.length > MAX_LOG_EVENTS)
      return foldLog({ did, input, crypto })
    const log = snapshotLog(input)
    if (!isCanonicalizable({ value: log })) return foldLog({ did, input: log, crypto })
    const key = JSON.stringify([did, digestOf(log)])
    let folds = this.#folds.get(crypto)
    if (folds == null) {
      folds = new Map()
      this.#folds.set(crypto, folds)
    }
    let folded = folds.get(key)
    if (folded == null) {
      folded =
        log.events.length === 0
          ? foldLog({ did, input: log, crypto })
          : this.#withEpoch({ did, input: log, crypto })
      folds.set(key, folded)
      folded.catch(() => folds.delete(key))
    }
    return structuredClone(await folded)
  }

  async #withEpoch({ did, input, crypto }: FoldLogParams): Promise<FoldResult> {
    const chain = await this.fold({ did, input: { chain: input.chain, events: [] }, crypto })
    if (!chain.ok) return chain
    const merged = await foldEpoch({
      did,
      chainStates: chain.states,
      events: input.events,
      crypto,
      foldScope: this,
    })
    if (!merged.ok) return { ok: false, reason: merged.reason, index: -1 }
    return { ...merged, states: chain.states }
  }

  async epoch({
    foldScope: _,
    crypto = nobleCrypto,
    ...input
  }: FoldEpochParams): Promise<FoldEpochDetail | FoldEpochRefusal> {
    const params = {
      ...input,
      chainStates: structuredClone(input.chainStates),
      events: snapshotEntries(input.events),
      trusted: input.trusted === undefined ? undefined : snapshotEntries(input.trusted),
      limits: input.limits === undefined ? undefined : { ...input.limits },
      crypto,
    }
    const content = {
      ...params,
      crypto: undefined,
      chainStates: params.chainStates.map((state) => ({
        ...state,
        deny: [...state.deny],
        members: [...state.members],
        tombstones: state.tombstones === undefined ? undefined : [...state.tombstones],
      })),
    }
    if (!isCanonicalizable({ value: content })) return foldEpochDetailed(params)
    const key = digestOf(content)
    let epochs = this.#epochs.get(crypto)
    if (epochs == null) {
      epochs = new Map()
      this.#epochs.set(crypto, epochs)
    }
    let folded = epochs.get(key)
    if (folded == null) {
      folded = foldEpochDetailed(params)
      epochs.set(key, folded)
      folded.catch(() => epochs.delete(key))
    }
    return structuredClone(await folded)
  }
}
