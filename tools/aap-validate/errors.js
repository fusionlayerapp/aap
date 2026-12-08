export const AAP_ERROR_CATALOG = Object.freeze({
  E_AAP_SCHEMA_INVALID: {
    code: 'E_AAP_SCHEMA_INVALID',
    level: 'ERROR',
    category: 'schema',
    retryable: false,
    message: 'AAP action descriptor is missing required fields or contains unknown properties.',
    hint: 'Ensure aap_version ("0.2" or "0.1"), id, name, version, description, side_effects, input_schema, and descriptor_signature are valid.',
  },
  E_AAP_SIGNATURE_MISMATCH: {
    code: 'E_AAP_SIGNATURE_MISMATCH',
    level: 'SECURITY',
    category: 'crypto',
    retryable: false,
    message: 'AAP descriptor_signature does not match canonical SHA-256 digest of the descriptor.',
    hint: 'Recompute sha256(canonicalJson(descriptorWithoutSignature)) whenever fields change.',
  },
  E_AAP_SIDE_EFFECT_CONFLICT: {
    code: 'E_AAP_SIDE_EFFECT_CONFLICT',
    level: 'ERROR',
    category: 'policy',
    retryable: false,
    message: 'AAP side_effects array contains "none" alongside side-effecting capabilities or duplicates.',
    hint: 'Use ["none"] exclusively for pure functions or list concrete side effects without "none".',
  },
  E_AAP_EXECUTION_PLANE_INVALID: {
    code: 'E_AAP_EXECUTION_PLANE_INVALID',
    level: 'ERROR',
    category: 'routing',
    retryable: false,
    message: 'Invalid execution_plane, egress_class, or ADK workflow metadata.',
    hint: 'Use execution_plane in [local, cloud, pal3_peer, hybrid] and egress_class in [local-only, peer-ok, cloud-ok].',
  },
  E_AAP_ECONOMY_INVALID: {
    code: 'E_AAP_ECONOMY_INVALID',
    level: 'ERROR',
    category: 'economy',
    retryable: false,
    message: 'Invalid AAP economy billing_model, basis points, or SLA parameter.',
    hint: 'Ensure creator_royalty_bps and compute_host_share_bps are integers in 0..10000.',
  },
})

export function lookupAapError(codeOrErr) {
  if (!codeOrErr) return null
  const raw = typeof codeOrErr === 'string' ? codeOrErr : (codeOrErr.code || codeOrErr.message || '')
  const upper = raw.trim().toUpperCase()
  if (AAP_ERROR_CATALOG[upper]) return AAP_ERROR_CATALOG[upper]
  if (raw.includes('signature')) return AAP_ERROR_CATALOG.E_AAP_SIGNATURE_MISMATCH
  if (raw.includes('side_effect')) return AAP_ERROR_CATALOG.E_AAP_SIDE_EFFECT_CONFLICT
  if (raw.includes('execution_plane') || raw.includes('egress_class') || raw.includes('adk.')) {
    return AAP_ERROR_CATALOG.E_AAP_EXECUTION_PLANE_INVALID
  }
  if (raw.includes('economy.')) return AAP_ERROR_CATALOG.E_AAP_ECONOMY_INVALID
  return AAP_ERROR_CATALOG.E_AAP_SCHEMA_INVALID
}
