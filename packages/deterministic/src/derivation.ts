import HDKey from 'micro-key-producer/slip10.js'

const DEFAULT_BASE_PATH = "44'/876'"
const INDEX_RE = /^\d+$/
const HARDENED_SEGMENT_RE = /^\d+['h]$/

function assertHardened(path: string): void {
  if (path === 'm') {
    return
  }
  const segments = path.slice(2).split('/')
  for (const segment of segments) {
    if (!HARDENED_SEGMENT_RE.test(segment)) {
      throw new Error(
        `Invalid derivation path "${path}": segment "${segment}" is not hardened. ` +
          "SLIP-0010 ed25519 requires every segment to be hardened (e.g. 0' or 0h).",
      )
    }
  }
}

export type ResolveDerivationPathParams = { keyID: string; basePath?: string }

export function resolveDerivationPath({
  basePath = DEFAULT_BASE_PATH,
  keyID,
}: ResolveDerivationPathParams): string {
  let path: string
  if (keyID.startsWith('m/') || keyID === 'm') {
    path = keyID
  } else if (INDEX_RE.test(keyID)) {
    path = `m/${basePath}/${keyID}'`
  } else {
    throw new Error(`Invalid keyID: "${keyID}" — expected a numeric index or full derivation path`)
  }
  assertHardened(path)
  const segments =
    path === 'm'
      ? []
      : path
          .slice(2)
          .split('/')
          .map((segment) => Number(segment.slice(0, -1)))
  if (
    segments.length === 0 ||
    (segments[0] === 44 &&
      (segments.length === 1 ||
        (segments[1] === 876 && (segments.length === 2 || segments[2] === 0 || segments[2] === 1))))
  ) {
    throw new Error(`Derivation path "${path}" is reserved for controller derivation`)
  }
  return path
}

export type DerivePrivateKeyParams = { seed: Uint8Array; path: string }

export function derivePrivateKey({ path, seed }: DerivePrivateKeyParams): Uint8Array {
  const root = HDKey.fromMasterSeed(seed)
  if (path === 'm') {
    return root.privateKey
  }
  return root.derive(path.replaceAll('h', "'")).privateKey
}
