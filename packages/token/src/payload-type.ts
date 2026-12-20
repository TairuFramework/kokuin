export type PayloadType =
  | 'mutation'
  | 'custody-receipt'
  | 'rpc'
  | 'space-envelope'
  | 'record-op'
  | 'jwe-wrapper'
  | 'leaf-cap'
  | 'join-cap'
  | 'handoff-grant'
  | 'access-default'
  | 'access-grant'
  | 'vault-grantor'
  | 'vault-manifest'
  | 'ledger-entry'
  | 'agent-cap'
  | 'cap-revocation'
  | 'recovery'
  | 'member-epoch'
  | 'member-grant'
  | 'controller'

export type SignerKind = 'write' | 'authority' | 'controller'

export const PAYLOAD_SIGNER: Record<PayloadType, SignerKind> = Object.freeze({
  mutation: 'write',
  'custody-receipt': 'write',
  rpc: 'write',
  'space-envelope': 'write',
  'record-op': 'write',
  'jwe-wrapper': 'write',
  'leaf-cap': 'authority',
  'join-cap': 'authority',
  'handoff-grant': 'authority',
  'access-default': 'authority',
  'access-grant': 'authority',
  'vault-grantor': 'authority',
  'vault-manifest': 'authority',
  'ledger-entry': 'authority',
  'agent-cap': 'authority',
  'cap-revocation': 'authority',
  recovery: 'authority',
  'member-epoch': 'authority',
  'member-grant': 'authority',
  controller: 'controller',
})

export function signerKind(payloadType: PayloadType): SignerKind {
  if (!Object.hasOwn(PAYLOAD_SIGNER, payloadType)) throw new Error('Invalid payload type')
  return PAYLOAD_SIGNER[payloadType]
}
