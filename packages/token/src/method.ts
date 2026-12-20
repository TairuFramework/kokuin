export type DIDMethodResolverResolveParams = { did: string; header: ResolveIssuerHeader }
export type DIDMethodResolverResolveHistoricParams = { did: string; header: ResolveIssuerHeader }
export type DIDMethodResolverResolveMemberParams = { subject: string; member: MemberQuery }
export type DIDMethodResolverResolveMemberHistoricParams = { subject: string; member: MemberQuery }

import type { AgreementAlgorithmName, SignatureAlgorithmName } from '@kokuin/crypto'

import type { ResolveIssuerHeader } from './did.js'

export type ResolvedSigningKey = {
  alg: SignatureAlgorithmName
  publicKey: Uint8Array
}

export type MemberQuery = { did: string; add: string; gen: number }

export type ResolvedMember = {
  leafKey: ResolvedSigningKey
  authorityKey: ResolvedSigningKey
  lease: number
}

export type ResolvedHistoricMember = ResolvedMember & { removed: boolean }

export type AgreementAlgorithm = AgreementAlgorithmName

export type ResolvedAgreementKey = {
  encoded: string
  alg: AgreementAlgorithm
  publicKey: Uint8Array
}

export type DIDMethodResolver = {
  method: string
  resolve(params: DIDMethodResolverResolveParams): Promise<ResolvedSigningKey>
  resolveHistoric?(params: DIDMethodResolverResolveHistoricParams): Promise<ResolvedSigningKey>
  resolveAgreementKey?(did: string): Promise<Array<ResolvedAgreementKey>>
  resolveDenySet?(did: string): Promise<ReadonlySet<string>>
  resolveMember?(params: DIDMethodResolverResolveMemberParams): Promise<ResolvedMember>
  resolveMemberHistoric?(
    params: DIDMethodResolverResolveMemberHistoricParams,
  ): Promise<ResolvedHistoricMember>
}

export type MethodRegistry = ReadonlyArray<DIDMethodResolver>

export type FindMethodResolverParams = { registry: MethodRegistry; did: string }

export function findMethodResolver({
  did,
  registry,
}: FindMethodResolverParams): DIDMethodResolver | undefined {
  const parts = did.split(':')
  if (parts.length < 3 || parts[0] !== 'did') {
    return undefined
  }
  const method = parts[1]
  return registry.find((entry) => entry.method === method)
}
