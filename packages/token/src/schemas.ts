import {
  SIGNATURE_ALGORITHM_DESCRIPTORS,
  type SignatureAlgorithms,
  signatureAlgorithms,
} from '@kokuin/crypto'
import { createValidator, type FromSchema, type Schema, type Validator } from '@sozai/schema'

/** @internal */
export const SUPPORTED_ALGORITHMS = SIGNATURE_ALGORITHM_DESCRIPTORS.map(({ name }) => name)

/** @internal */
export const signatureAlgorithmSchema = {
  type: 'string',
  enum: SUPPORTED_ALGORITHMS,
} as const satisfies Schema
/** @internal */
export type SignatureAlgorithm = FromSchema<typeof signatureAlgorithmSchema>

/** @internal */
export const validateAlgorithm = createValidator(signatureAlgorithmSchema)

export const signedHeaderSchema = {
  type: 'object',
  properties: {
    typ: { type: 'string', const: 'JWT' },
    alg: signatureAlgorithmSchema,
    kid: { type: 'string' },
  },
  required: ['typ', 'alg'],
  additionalProperties: true,
} as const satisfies Schema
/** @internal */
export type SignedHeader = FromSchema<typeof signedHeaderSchema>

const signedHeaderValidators = new WeakMap<SignatureAlgorithms, Validator<SignedHeader>>()

/** @internal */
export const validateSignedHeader = createSignedHeaderValidator({})

export type CreateSignedHeaderValidatorParams = { algorithms?: SignatureAlgorithms }

export function createSignedHeaderValidator({
  algorithms = signatureAlgorithms,
}: CreateSignedHeaderValidatorParams): Validator<SignedHeader> {
  const cached = signedHeaderValidators.get(algorithms)
  if (cached != null) return cached
  const validator = createValidator({
    ...signedHeaderSchema,
    properties: {
      ...signedHeaderSchema.properties,
      alg:
        algorithms.descriptors.length === 0
          ? false
          : { type: 'string', enum: algorithms.descriptors.map(({ name }) => name) },
    },
  } as const)
  signedHeaderValidators.set(algorithms, validator)
  return validator
}

export const unsignedHeaderSchema = {
  type: 'object',
  properties: {
    typ: { type: 'string', const: 'JWT' },
    alg: { type: 'string', const: 'none' },
  },
  required: ['typ', 'alg'],
  additionalProperties: true,
} as const satisfies Schema
/** @internal */
export type UnsignedHeader = FromSchema<typeof unsignedHeaderSchema>

/** @internal */
export const validateUnsignedHeader = createValidator(unsignedHeaderSchema)

/** @internal */
export const supportedHeaderSchema = {
  anyOf: [signedHeaderSchema, unsignedHeaderSchema],
} as const satisfies Schema
/** @internal */
export type SupportedHeader = FromSchema<typeof supportedHeaderSchema>

/** @internal */
export const capabilitySchema = {
  anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }],
} as const satisfies Schema

export const signedPayloadSchema = {
  type: 'object',
  properties: {
    iss: { type: 'string' },
    sub: { type: 'string' },
    aud: { type: 'string' },
    cap: capabilitySchema,
    exp: { type: 'number' },
    nbf: { type: 'number' },
    iat: { type: 'number' },
  },
  required: ['iss'],
  additionalProperties: true,
} as const satisfies Schema
export type SignedPayload = FromSchema<typeof signedPayloadSchema>

/** @internal */
export const validateSignedPayload = createValidator(signedPayloadSchema)
