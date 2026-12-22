import { type CryptoProvider, nobleCrypto, type VerifyItem } from '@kokuin/crypto'
import { decodePeer4 } from '@kokuin/token'
import { toB64U } from '@sozai/codec'

import { digestOf, isCanonicalizable } from './canonical.js'
import { shareSignatureMemo } from './events.js'
import {
  type FoldEpochDetail,
  type FoldEpochParams,
  type FoldEpochRefusal,
  foldEpoch,
  foldEpochWithTarget,
} from './fold-epoch.js'
import {
  type FoldLogParams,
  type FoldResult,
  foldLog,
  foldLogWithTarget,
  withChainDocuments,
} from './fold-log.js'
import { createKeyTarget } from './fold-members.js'
import { MAX_LOG_EVENTS } from './limits.js'
import { type ControllerLog, isControllerLog, MALFORMED_LOG } from './log-shape.js'
import { snapshotEntries, snapshotLog } from './log-snapshot.js'
import { type MemberDocument, SNAPSHOT_MEMBER_DID_MISMATCH } from './member-documents.js'
import { hasOnlyWireFields } from './wire-fields.js'

export type { ControllerFoldOptions } from './fold-types.js'

type VerifiedChain = {
  did: string
  log: ControllerLog
  result: Extract<FoldResult, { ok: true }>
}

export class ControllerFoldScope {
  #target = createKeyTarget()
  #verifiers = new WeakMap<CryptoProvider, CryptoProvider>()
  #chains = new WeakMap<CryptoProvider, Map<string, VerifiedChain>>()
  #epochs = new WeakMap<CryptoProvider, Map<string, Promise<FoldEpochDetail | FoldEpochRefusal>>>()
  #folds = new WeakMap<CryptoProvider, Map<string, Promise<FoldResult>>>()

  #verificationCrypto(crypto: CryptoProvider): CryptoProvider {
    let verifier = this.#verifiers.get(crypto)
    if (verifier == null) {
      const checks = new Map<string, Promise<Array<boolean>>>()
      verifier = {
        ...crypto,
        verifyBatch(items: Array<VerifyItem>): Promise<Array<boolean>> {
          const key = digestOf(
            items.map((item) => ({
              alg: item.alg,
              message: toB64U(item.message),
              signature: toB64U(item.signature),
              publicKey: toB64U(item.publicKey),
            })),
          )
          let checked = checks.get(key)
          if (checked == null) {
            checked = Promise.resolve().then(() => crypto.verifyBatch(items))
            checks.set(key, checked)
            checked.catch(() => checks.delete(key))
          }
          return checked.then((results) => [...results])
        },
      }
      shareSignatureMemo(verifier, crypto)
      this.#verifiers.set(crypto, verifier)
    }
    return verifier
  }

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
      const prefix = this.#verifiedPrefix({ did, input: log, crypto })
      folded =
        prefix == null
          ? log.events.length === 0
            ? foldLogWithTarget({
                params: { did, input: log, crypto: this.#verificationCrypto(crypto) },
                target: this.#target,
              })
            : this.#withEpoch({ did, input: log, crypto })
          : Promise.resolve(prefix)
      folds.set(key, folded)
      folded.catch(() => folds.delete(key))
      if (log.events.length === 0) {
        folded.then(
          (result) => {
            if (!result.ok) return
            let chains = this.#chains.get(crypto)
            if (chains == null) {
              chains = new Map()
              this.#chains.set(crypto, chains)
            }
            chains.set(key, { did, log, result })
          },
          () => folds.delete(key),
        )
      }
    }
    return structuredClone(await folded)
  }

  #verifiedPrefix({ did, input, crypto = nobleCrypto }: FoldLogParams): FoldResult | undefined {
    if (input.events.length !== 0 || input.chain.length === 0) return undefined
    const wanted = digestOf(input)
    for (const verified of this.#chains.get(crypto)?.values() ?? []) {
      if (verified.did !== did || verified.log.chain.length < input.chain.length) continue
      const chain = verified.log.chain.slice(0, input.chain.length)
      if (digestOf({ chain, events: [] }) !== wanted) continue
      const states = verified.result.states.slice(0, chain.length)
      const head = states.at(-1)
      if (
        head == null ||
        states.length !== chain.length ||
        states.some((state, index) => state.digest !== digestOf(chain[index]?.event))
      )
        continue
      return { ok: true, states, head, applied: [], pending: 0, rejected: 0 }
    }
    return undefined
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
    return { ...merged, head: withChainDocuments(merged.head, chain.states), states: chain.states }
  }

  async epoch({
    foldScope: _,
    crypto = nobleCrypto,
    ...input
  }: FoldEpochParams): Promise<FoldEpochDetail | FoldEpochRefusal> {
    if (
      !input.events.every(hasOnlyWireFields) ||
      (input.trusted !== undefined && !input.trusted.every(hasOnlyWireFields))
    ) {
      return { ok: false, reason: MALFORMED_LOG }
    }
    const params = {
      did: input.did,
      chainStates: structuredClone(input.chainStates),
      events: snapshotEntries(input.events),
      trusted: input.trusted === undefined ? undefined : snapshotEntries(input.trusted),
      limits: input.limits === undefined ? undefined : { ...input.limits },
      crypto: this.#verificationCrypto(crypto),
    }
    const verified = new Map<MemberDocument, string>()
    for (const state of params.chainStates) {
      for (const [short, document] of state.documents) {
        let expected = verified.get(document)
        if (expected === undefined) {
          try {
            expected = decodePeer4({ longForm: document.did }).shortForm
          } catch {
            return { ok: false, reason: SNAPSHOT_MEMBER_DID_MISMATCH }
          }
          verified.set(document, expected)
        }
        if (expected !== short) return { ok: false, reason: SNAPSHOT_MEMBER_DID_MISMATCH }
      }
    }
    const content = {
      ...params,
      crypto: undefined,
      chainStates: params.chainStates.map((state, index) => {
        const previous = params.chainStates[index - 1]?.agreementHistory
        const history = state.agreementHistory
        const extendsPrevious =
          previous !== undefined &&
          previous.length <= history.length &&
          previous.every((record, i) => record === history[i])
        return {
          ...state,
          agreementHistory: extendsPrevious
            ? { appended: history.slice(previous.length) }
            : history,
          deny: [...state.deny],
          documents: [...state.documents.keys()],
          members: [...state.members],
          tombstones: state.tombstones === undefined ? undefined : [...state.tombstones],
        }
      }),
    }
    if (!isCanonicalizable({ value: content }))
      return foldEpochWithTarget({ params, target: this.#target })
    const key = digestOf(content)
    let epochs = this.#epochs.get(crypto)
    if (epochs == null) {
      epochs = new Map()
      this.#epochs.set(crypto, epochs)
    }
    let folded = epochs.get(key)
    if (folded == null) {
      folded = foldEpochWithTarget({ params, target: this.#target })
      epochs.set(key, folded)
      folded.catch(() => epochs.delete(key))
    }
    return structuredClone(await folded)
  }
}
