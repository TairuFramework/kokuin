import type { CryptoOptions } from '@kokuin/token'

import { type FoldResult, foldLog, type KeyState } from './fold.js'
import { foldError } from './fold-error.js'
import { type ControllerLog, isControllerLog, MALFORMED_LOG } from './log.js'

type CurrentStateParams = {
  did: string
  log: ControllerLog
  context: string
} & CryptoOptions

function lastState(did: string, context: string, result: FoldResult): KeyState {
  if (!result.ok) {
    throw foldError(
      result.reason,
      `${context}: invalid log for ${did}: ${result.reason} at event ${result.index}`,
    )
  }
  const last = result.states[result.states.length - 1]
  if (last === undefined) {
    throw new Error(`${context}: no state produced for ${did}`)
  }
  return last
}

export async function currentState({
  did,
  log,
  context,
  ...options
}: CurrentStateParams): Promise<KeyState> {
  if (!isControllerLog(log)) {
    throw foldError(
      MALFORMED_LOG,
      `${context}: invalid log for ${did}: ${MALFORMED_LOG} at event 0`,
    )
  }
  return lastState(
    did,
    context,
    await foldLog({ ...options, did, input: { chain: log.chain, events: [] } }),
  )
}
