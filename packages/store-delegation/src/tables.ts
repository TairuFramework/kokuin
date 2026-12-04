import type { CreatedAtColumn, UpdatedAtColumn } from '@hozon/adapter'
import type { Generated, Insertable, Selectable } from '@hozon/db'

export type DelegationTokenTable = {
  jti: string
  grantor: string
  audience: string
  token: string
  resource: string
  act: string
  exp: number
  superseded: Generated<number>
  hlc: string
  created_at: CreatedAtColumn
  updated_at: UpdatedAtColumn
}

export type DelegationToken = Selectable<DelegationTokenTable>
export type InsertDelegationToken = Insertable<DelegationTokenTable>

export type RevokedCapabilityTable = {
  jti: string
  revoker_did: string
  revoked_iat: number
  revocation_token: string
  verified_at: number | null
  cap_exp: number | null
  hlc: string
  created_at: CreatedAtColumn
  updated_at: UpdatedAtColumn
}

export type RevokedCapability = Selectable<RevokedCapabilityTable>
export type InsertRevokedCapability = Insertable<RevokedCapabilityTable>

export type HeldRevocation = {
  jti: string
  grantor: string
  audience: string
  revoker_did: string
  revoked_iat: number
  verified_at: number
  cap_exp: number | null
}

export type DelegationStoreTables = {
  delegation_tokens: DelegationTokenTable
  revoked_capabilities: RevokedCapabilityTable
}
