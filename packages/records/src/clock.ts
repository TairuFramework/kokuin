import { HLC, type HLCTimestamp } from '@sozai/hlc'

const COUNTER_CEILING = 1e8

export function parseCanonicalHLC(hlc: string): HLCTimestamp | null {
  const parsed = HLC.tryParse(hlc)
  if (parsed === null || parsed.counter >= COUNTER_CEILING) {
    return null
  }
  return HLC.serialize(parsed) === hlc ? parsed : null
}

export function compareRecordDecisionHLC(left: string, right: string): number {
  const leftStamp = parseCanonicalHLC(left)
  const rightStamp = parseCanonicalHLC(right)
  if (leftStamp === null || rightStamp === null)
    throw new Error('Record decision HLC must be canonical')
  return HLC.compare(leftStamp, rightStamp)
}

export type ParseBoundedHLCParams = { hlc: string; nowMS: number; maxDriftMS: number }

export function parseBoundedHLC({
  maxDriftMS,
  nowMS,
  hlc,
}: ParseBoundedHLCParams): HLCTimestamp | null {
  if (!Number.isFinite(nowMS) || !(maxDriftMS >= 0)) {
    return null
  }
  const parsed = parseCanonicalHLC(hlc)
  if (parsed === null || parsed.wallTime - nowMS > maxDriftMS) {
    return null
  }
  return parsed
}
