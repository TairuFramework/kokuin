const CHAIN_FIELDS = ['v', 't', 'i', 'g', 's', 'p', 'crit']
const EPOCH_FIELDS = ['v', 't', 'i', 'g', 'e', 'p', 'crit', 'by']
const KEY_FIELDS = ['k', 'ka', 'n', 'kt', 'nt']
const EVENT_FIELDS: Readonly<Record<string, ReadonlyArray<string>>> = {
  icp: [...CHAIN_FIELDS, ...KEY_FIELDS, 'r'],
  rot: [...CHAIN_FIELDS, ...KEY_FIELDS, 'a', 'm', 'u', 'd'],
  add: [...EPOCH_FIELDS, 'did', 'key', 'lease'],
  ren: [...EPOCH_FIELDS, 'add', 'lease'],
  rmv: [...EPOCH_FIELDS, 'add'],
  rev: [...EPOCH_FIELDS, 'x'],
}

function onlyFields(value: object, fields: ReadonlyArray<string>): boolean {
  return (
    Array.isArray(value) ||
    (Object.keys(value).every((key) => fields.includes(key)) &&
      Object.values(value).every((entry) => !Object.is(entry, -0)))
  )
}

function memberFields(value: unknown): boolean {
  return (
    value === null || typeof value !== 'object' || onlyFields(value, ['did', 'key', 'add', 'lease'])
  )
}

export function hasOnlyWireFields(value: unknown): boolean {
  if (value === null || typeof value !== 'object') return true
  if (!onlyFields(value, ['event', 'sigs', 'recoveryKey'])) return false
  const { event } = value as { event?: unknown }
  if (event === null || typeof event !== 'object') return true
  const body = event as Record<string, unknown>
  const fields =
    typeof body.t === 'string' && Object.hasOwn(EVENT_FIELDS, body.t)
      ? EVENT_FIELDS[body.t]
      : undefined
  // Unknown event types retain the existing criticality handling for common fields.
  if (!onlyFields(body, fields ?? [...CHAIN_FIELDS, ...EPOCH_FIELDS])) return false
  return ['m', 'u'].every((key) => !Array.isArray(body[key]) || body[key].every(memberFields))
}
