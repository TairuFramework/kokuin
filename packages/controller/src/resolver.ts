import { nobleCrypto } from '@kokuin/crypto'
import type { DIDMethodResolver } from '@kokuin/token'
import { isControllerDID } from '@kokuin/token'

import type { EpochLimits } from './epoch.js'
import { ControllerErrors } from './error-registry.js'
import { memoizedAuthoritativeLog } from './fold-memo.js'
import type { ControllerFoldOptions } from './fold-scope.js'
import type { LogStore } from './history.js'
import {
  type ControllerLog,
  type DigestedControllerLog,
  isControllerLog,
  isDigestedControllerLog,
} from './log.js'
import { type ControllerMethodResolver, type FoldedView, resolverOver } from './state-resolver.js'

type CreateControllerResolverWithinParams = {
  options: ControllerResolverOptions
  limits?: Partial<EpochLimits>
}

const CONTEXT = 'Controller resolver'

export type ControllerResolverOptions = ControllerFoldOptions & {
  loadLog(did: string): Promise<ControllerLog | DigestedControllerLog | undefined>
  history?: LogStore
}

export type ControllerResolver = DIDMethodResolver & { frozen(): DIDMethodResolver }

export type ControllerResolverWithMembers = ControllerMethodResolver & {
  frozen(): ControllerMethodResolver
}

export function createControllerResolver(
  options: ControllerResolverOptions,
): ControllerResolverWithMembers {
  return createControllerResolverWithin({ options })
}

export function createControllerResolverWithin({
  options,
  limits,
}: CreateControllerResolverWithinParams): ControllerResolverWithMembers {
  const { loadLog, history, crypto = nobleCrypto, foldScope } = options
  const inFlight = new Map<string, Promise<FoldedView>>()

  async function computeView(did: string): Promise<FoldedView> {
    const loaded = await loadLog(did)
    const { log, digest } =
      loaded != null && isDigestedControllerLog(loaded)
        ? loaded
        : { log: loaded, digest: undefined }
    if (log == null || (isControllerLog(log) && log.chain.length === 0)) {
      throw ControllerErrors.create('CONTROLLER_UNKNOWN', { message: `Unknown DID: ${did}` })
    }
    if (history == null) {
      return (
        await memoizedAuthoritativeLog({
          params: {
            did,
            loaded: log,
            loadedDigest: digest,
            seen: undefined,
            context: CONTEXT,
            crypto,
            foldScope,
          },
          limits,
        })
      ).result
    }
    let view: FoldedView | undefined
    await history.merge({
      did,
      update: async (seen) => {
        const settled = await memoizedAuthoritativeLog({
          params: {
            did,
            loaded: log,
            loadedDigest: digest,
            seen,
            context: CONTEXT,
            crypto,
            foldScope,
          },
          limits,
        })
        view = settled.result
        return settled.log
      },
    })
    if (view === undefined) {
      throw new Error(`${CONTEXT}: the log store did not run the merge for ${did}`)
    }
    return view
  }

  async function loadView(did: string): Promise<FoldedView> {
    if (!isControllerDID(did)) {
      throw ControllerErrors.create('CONTROLLER_UNKNOWN', { message: `Unknown DID: ${did}` })
    }
    const pending = inFlight.get(did)
    if (pending != null) {
      return await pending
    }
    const fold = Promise.resolve().then(async () => await computeView(did))
    inFlight.set(did, fold)
    try {
      return await fold
    } finally {
      inFlight.delete(did)
    }
  }

  return {
    ...resolverOver(loadView),
    frozen(): ControllerMethodResolver {
      const views = new Map<string, Promise<FoldedView>>()
      return resolverOver(async (did) => {
        const known = views.get(did)
        if (known !== undefined) {
          return known
        }
        const view = loadView(did)
        views.set(did, view)
        view.catch(() => {
          if (views.get(did) === view) {
            views.delete(did)
          }
        })
        return view
      })
    },
  }
}
