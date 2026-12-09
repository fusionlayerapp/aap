#!/usr/bin/env node
/**
 * AAP Action Descriptor validator — CLI + programmatic API.
 *
 * Usage:
 *   node tools/aap-validate/index.js <descriptor.json>
 *
 * Programmatic:
 *   import { validate } from './tools/aap-validate/index.js'
 *   const result = validate(descriptor)   // { valid: bool, errors: string[] }
 */

import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { AAP_ERROR_CATALOG, lookupAapError } from './errors.js'

const NL = String.fromCharCode(10)

const VALID_SIDE_EFFECTS = new Set([
  'none', 'network', 'file_read', 'file_write',
  'database_read', 'database_write', 'ui', 'process', 'secret_access',
])

const VALID_PRINCIPAL_KINDS = new Set(['user', 'operator', 'system'])
const VALID_INVOCATION_MODES = new Set(['sync', 'async', 'streaming'])
const VALID_EXECUTION_PLANES = new Set(['local', 'cloud', 'pal3_peer', 'hybrid'])
const VALID_EGRESS_CLASSES = new Set(['local-only', 'peer-ok', 'cloud-ok'])
const VALID_CATALOG_TIERS = new Set(['primitive', 'blueprint', 'mesh_service'])
const VALID_ADK_WORKFLOW_TYPES = new Set(['llm', 'sequential', 'parallel', 'loop'])
const VALID_BILLING_MODELS = new Set(['free', 'per_call', 'per_token', 'royalty'])

const NAME_PATTERN = /^[a-z][a-z0-9_]*$/
const SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
const SHA256_SIG_PATTERN = /^sha256:[0-9a-f]{64}$/

export const DEFAULT_AAP_VERSION = '0.2'
export const SUPPORTED_AAP_VERSIONS = Object.freeze(['0.1', '0.2'])

// additionalProperties: false in schema/v0.2/action-descriptor.schema.json — kept in sync with it.
const KNOWN_ROOT_KEYS = new Set([
  'aap_version', 'id', 'name', 'version', 'description', 'side_effects',
  'input_schema', 'descriptor_signature', 'output_schema', 'authorization',
  'invocation', 'vendor', 'execution_plane', 'egress_class', 'catalog_tier',
  'adk', 'economy', 'tags',
])
const KNOWN_AUTHORIZATION_KEYS = new Set(['required', 'scopes', 'principal_kind'])
const KNOWN_INVOCATION_KEYS = new Set(['mode', 'timeout_ms', 'idempotent', 'cancellable'])
const KNOWN_ADK_KEYS = new Set(['workflow_type', 'output_key', 'sub_agents', 'transfer_allowed'])
const KNOWN_ECONOMY_KEYS = new Set([
  'billing_model', 'price_per_call_usd', 'creator_royalty_bps', 'compute_host_share_bps', 'max_cost_usd', 'sla_latency_ms',
])

function unknownKeys(obj, known) {
  return Object.keys(obj).filter((k) => !known.has(k))
}

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys)
  if (!v || typeof v !== 'object') return v
  const out = {}
  for (const k of Object.keys(v).sort()) out[k] = sortKeys(v[k])
  return out
}

function canonicalJson(obj) {
  return JSON.stringify(sortKeys(obj))
}

function sha256Hex(s) {
  return createHash('sha256').update(s, 'utf8').digest('hex')
}

export function validate(descriptor, options = {}) {
  const errors = []

  if (!descriptor || typeof descriptor !== 'object') {
    return { valid: false, errors: ['descriptor_not_object'] }
  }

  // Required fields
  const required = ['aap_version', 'id', 'name', 'version', 'description', 'side_effects', 'input_schema', 'descriptor_signature']
  for (const f of required) {
    if (!(f in descriptor)) errors.push(`missing_required:${f}`)
  }

  if (errors.length) return { valid: false, errors }

  // Unknown top-level fields (schema: additionalProperties: false)
  for (const k of unknownKeys(descriptor, KNOWN_ROOT_KEYS)) {
    errors.push(`unknown_property:${k}`)
  }

  // aap_version
  const expectedVersion = options?.version
  if (expectedVersion) {
    if (descriptor.aap_version !== expectedVersion) {
      errors.push(`aap_version_must_be_${String(expectedVersion).replace(/\./g, '_')}`)
    }
  } else if (!SUPPORTED_AAP_VERSIONS.includes(descriptor.aap_version)) {
    errors.push('aap_version_unsupported')
  }

  // id
  if (typeof descriptor.id !== 'string' || descriptor.id.length < 1 || descriptor.id.length > 256) {
    errors.push('id_invalid')
  }

  // name
  if (typeof descriptor.name !== 'string' || !NAME_PATTERN.test(descriptor.name) || descriptor.name.length > 128) {
    errors.push('name_invalid')
  }

  // version
  if (typeof descriptor.version !== 'string' || !SEMVER_PATTERN.test(descriptor.version)) {
    errors.push('version_must_be_semver')
  }

  // description
  if (typeof descriptor.description !== 'string' || descriptor.description.length < 1 || descriptor.description.length > 512) {
    errors.push('description_invalid')
  }

  // side_effects
  if (!Array.isArray(descriptor.side_effects)) {
    errors.push('side_effects_must_be_array')
  } else {
    const seen = new Set()
    for (const v of descriptor.side_effects) {
      if (!VALID_SIDE_EFFECTS.has(v)) errors.push(`side_effect_unknown:${v}`)
      if (seen.has(v)) errors.push(`side_effect_duplicate:${v}`)
      seen.add(v)
    }
    if (seen.has('none') && seen.size > 1) errors.push('side_effect_none_with_others')
  }

  // input_schema
  if (!descriptor.input_schema || typeof descriptor.input_schema !== 'object') {
    errors.push('input_schema_must_be_object')
  }

  // descriptor_signature format
  if (!SHA256_SIG_PATTERN.test(descriptor.descriptor_signature)) {
    errors.push('descriptor_signature_invalid_format')
  } else {
    // Verify signature
    const clone = JSON.parse(JSON.stringify(descriptor))
    delete clone.descriptor_signature
    const computed = sha256Hex(canonicalJson(clone))
    const declared = descriptor.descriptor_signature.slice('sha256:'.length)
    if (computed !== declared) errors.push('descriptor_signature_mismatch')
  }

  // Optional: authorization
  if ('authorization' in descriptor) {
    const auth = descriptor.authorization
    if (!auth || typeof auth !== 'object') {
      errors.push('authorization_must_be_object')
    } else {
      for (const k of unknownKeys(auth, KNOWN_AUTHORIZATION_KEYS)) {
        errors.push(`authorization.unknown_property:${k}`)
      }
      if ('required' in auth && typeof auth.required !== 'boolean') errors.push('authorization.required_must_be_bool')
      if ('scopes' in auth) {
        if (!Array.isArray(auth.scopes)) errors.push('authorization.scopes_must_be_array')
        else {
          for (const s of auth.scopes) {
            if (typeof s !== 'string' || s.length < 1) errors.push('authorization.scope_entry_invalid')
          }
        }
      }
      if ('principal_kind' in auth && !VALID_PRINCIPAL_KINDS.has(auth.principal_kind)) {
        errors.push(`authorization.principal_kind_unknown:${auth.principal_kind}`)
      }
    }
  }

  // Optional: invocation
  if ('invocation' in descriptor) {
    const inv = descriptor.invocation
    if (!inv || typeof inv !== 'object') {
      errors.push('invocation_must_be_object')
    } else {
      for (const k of unknownKeys(inv, KNOWN_INVOCATION_KEYS)) {
        errors.push(`invocation.unknown_property:${k}`)
      }
      if ('mode' in inv && !VALID_INVOCATION_MODES.has(inv.mode)) {
        errors.push(`invocation.mode_unknown:${inv.mode}`)
      }
      if ('timeout_ms' in inv && (!Number.isInteger(inv.timeout_ms) || inv.timeout_ms < 1)) {
        errors.push('invocation.timeout_ms_must_be_positive_integer')
      }
      if ('idempotent' in inv && typeof inv.idempotent !== 'boolean') {
        errors.push('invocation.idempotent_must_be_bool')
      }
      if ('cancellable' in inv && typeof inv.cancellable !== 'boolean') {
        errors.push('invocation.cancellable_must_be_bool')
      }
    }
  }

  // Optional: execution_plane
  if ('execution_plane' in descriptor && !VALID_EXECUTION_PLANES.has(descriptor.execution_plane)) {
    errors.push(`execution_plane_unknown:${descriptor.execution_plane}`)
  }

  // Optional: egress_class
  if ('egress_class' in descriptor && !VALID_EGRESS_CLASSES.has(descriptor.egress_class)) {
    errors.push(`egress_class_unknown:${descriptor.egress_class}`)
  }

  // Optional: catalog_tier
  if ('catalog_tier' in descriptor && !VALID_CATALOG_TIERS.has(descriptor.catalog_tier)) {
    errors.push(`catalog_tier_unknown:${descriptor.catalog_tier}`)
  }

  // Optional: adk
  if ('adk' in descriptor) {
    const adk = descriptor.adk
    if (!adk || typeof adk !== 'object' || Array.isArray(adk)) {
      errors.push('adk_must_be_object')
    } else {
      for (const k of unknownKeys(adk, KNOWN_ADK_KEYS)) {
        errors.push(`adk.unknown_property:${k}`)
      }
      if ('workflow_type' in adk && !VALID_ADK_WORKFLOW_TYPES.has(adk.workflow_type)) {
        errors.push(`adk.workflow_type_unknown:${adk.workflow_type}`)
      }
      if ('output_key' in adk && (typeof adk.output_key !== 'string' || adk.output_key.length < 1 || adk.output_key.length > 128)) {
        errors.push('adk.output_key_invalid')
      }
      if ('sub_agents' in adk) {
        if (!Array.isArray(adk.sub_agents) || adk.sub_agents.some((s) => typeof s !== 'string' || s.length < 1)) {
          errors.push('adk.sub_agents_must_be_string_array')
        }
      }
      if ('transfer_allowed' in adk && typeof adk.transfer_allowed !== 'boolean') {
        errors.push('adk.transfer_allowed_must_be_bool')
      }
    }
  }

  // Optional: economy
  if ('economy' in descriptor) {
    const econ = descriptor.economy
    if (!econ || typeof econ !== 'object' || Array.isArray(econ)) {
      errors.push('economy_must_be_object')
    } else {
      for (const k of unknownKeys(econ, KNOWN_ECONOMY_KEYS)) {
        errors.push(`economy.unknown_property:${k}`)
      }
      if ('billing_model' in econ && !VALID_BILLING_MODELS.has(econ.billing_model)) {
        errors.push(`economy.billing_model_unknown:${econ.billing_model}`)
      }
      if ('price_per_call_usd' in econ && (typeof econ.price_per_call_usd !== 'number' || !Number.isFinite(econ.price_per_call_usd) || econ.price_per_call_usd < 0)) {
        errors.push('economy.price_per_call_usd_must_be_non_negative_number')
      }
      if ('creator_royalty_bps' in econ && (!Number.isInteger(econ.creator_royalty_bps) || econ.creator_royalty_bps < 0 || econ.creator_royalty_bps > 10000)) {
        errors.push('economy.creator_royalty_bps_must_be_bps_integer')
      }
      if ('compute_host_share_bps' in econ && (!Number.isInteger(econ.compute_host_share_bps) || econ.compute_host_share_bps < 0 || econ.compute_host_share_bps > 10000)) {
        errors.push('economy.compute_host_share_bps_must_be_bps_integer')
      }
      if ('max_cost_usd' in econ && (typeof econ.max_cost_usd !== 'number' || !Number.isFinite(econ.max_cost_usd) || econ.max_cost_usd < 0)) {
        errors.push('economy.max_cost_usd_must_be_non_negative_number')
      }
      if ('sla_latency_ms' in econ && (!Number.isInteger(econ.sla_latency_ms) || econ.sla_latency_ms < 1)) {
        errors.push('economy.sla_latency_ms_must_be_positive_integer')
      }
    }
  }

  return { valid: errors.length === 0, errors }
}

export function inspectDescriptor(descriptor) {
  const res = validate(descriptor)
  const clone = JSON.parse(JSON.stringify(descriptor || {}))
  delete clone.descriptor_signature
  const computed = sha256Hex(canonicalJson(clone))
  const protocolVersion = SUPPORTED_AAP_VERSIONS.includes(descriptor?.aap_version)
    ? descriptor.aap_version
    : DEFAULT_AAP_VERSION
  return {
    protocol: `AAP/${protocolVersion}`,
    valid: res.valid,
    id: descriptor?.id || null,
    name: descriptor?.name || null,
    version: descriptor?.version || null,
    execution_plane: descriptor?.execution_plane || 'local',
    egress_class: descriptor?.egress_class || 'local-only',
    catalog_tier: descriptor?.catalog_tier || 'primitive',
    side_effects: descriptor?.side_effects || [],
    declaredSignature: descriptor?.descriptor_signature || null,
    computedSignature: `sha256:${computed}`,
    errors: res.errors,
    catalogEntries: res.errors.map((e) => lookupAapError(e)).filter(Boolean),
  }
}

export function runAapDoctor() {
  const sample = {
    aap_version: DEFAULT_AAP_VERSION,
    id: 'doc-1',
    name: 'doctor_probe',
    version: '1.0.0',
    description: 'Doctor self-check descriptor',
    side_effects: ['none'],
    input_schema: { type: 'object' },
  }
  sample.descriptor_signature = `sha256:${sha256Hex(canonicalJson(sample))}`
  const res = validate(sample, { version: DEFAULT_AAP_VERSION })
  const checks = [
    { name: 'canonical_descriptor_signing', status: res.valid ? 'ok' : 'error', detail: 'Canonical JSON + SHA-256 signature verified' },
    { name: 'error_catalog', status: Object.keys(AAP_ERROR_CATALOG).length >= 5 ? 'ok' : 'error', detail: `${Object.keys(AAP_ERROR_CATALOG).length} structured error codes registered` },
  ]
  return { healthy: checks.every((c) => c.status === 'ok'), protocol: `AAP/${DEFAULT_AAP_VERSION}`, checks }
}

export function writeAapOutputFile(filePath, payload, textOutput, { append = false } = {}) {
  if (!filePath) return null
  const abs = resolve(filePath)
  mkdirSync(dirname(abs), { recursive: true })
  const lower = abs.toLowerCase()
  if (append || lower.endsWith('.jsonl') || lower.endsWith('.ndjson')) {
    const line = JSON.stringify(payload !== undefined ? payload : { output: textOutput }) + NL
    if (append) appendFileSync(abs, line, 'utf8')
    else writeFileSync(abs, line, 'utf8')
    return abs
  }
  const content =
    lower.endsWith('.json') && payload !== undefined
      ? JSON.stringify(payload, null, 2) + NL
      : String(textOutput) + (String(textOutput).endsWith(NL) ? '' : NL)
  writeFileSync(abs, content, 'utf8')
  return abs
}

function extractOption(argv, flags) {
  let value = null
  const rest = []
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]
    const eqFlag = flags.find((f) => token.startsWith(`${f}=`))
    if (eqFlag) {
      value = token.slice(eqFlag.length + 1)
      continue
    }
    if (flags.includes(token)) {
      if (i + 1 < argv.length) {
        value = argv[i + 1]
        i += 1
      }
      continue
    }
    rest.push(token)
  }
  return { value, rest }
}

export function runAapCli(argv = process.argv.slice(2)) {
  const jsonFlag = argv.includes('--json')
  const appendFlag = argv.includes('--append')
  const stripped = argv.filter((a) => a !== '--json' && a !== '--append')
  const { value: specVersion, rest: argsAfterVer } = extractOption(stripped, ['--spec-version'])
  const { value: outFile, rest: args } = extractOption(argsAfterVer, ['-o', '--out', '--output', '--log-file'])
  const outputPath = outFile || process.env.AAP_DIAG_OUTPUT_FILE || null
  const finalize = (exitCode, output, payload) => {
    const written = writeAapOutputFile(outputPath, payload, output, { append: appendFlag })
    return { exitCode, output, outputFile: written, payload }
  }

  const cmd = args[0]

  if (cmd === 'doctor' || cmd === 'conformance') {
    const doc = runAapDoctor()
    const output = jsonFlag
      ? JSON.stringify(doc, null, 2)
      : [`AAP Doctor: ${doc.healthy ? 'HEALTHY' : 'UNHEALTHY'}`, ...doc.checks.map((c) => `  [${c.status.toUpperCase()}] ${c.name}: ${c.detail}`)].join(NL)
    return finalize(doc.healthy ? 0 : 1, output, doc)
  }

  if (cmd === 'errors') {
    const code = args[1]
    if (code) {
      const entry = AAP_ERROR_CATALOG[code.toUpperCase()]
      if (!entry) {
        const payload = { error: `Unknown code: ${code}` }
        return finalize(1, jsonFlag ? JSON.stringify(payload) : payload.error, payload)
      }
      const output = jsonFlag ? JSON.stringify(entry, null, 2) : `${entry.code} [${entry.level}] — ${entry.message}${NL}  Hint: ${entry.hint}`
      return finalize(0, output, entry)
    }
    const all = Object.values(AAP_ERROR_CATALOG)
    const output = jsonFlag ? JSON.stringify(all, null, 2) : all.map((e) => `${e.code} [${e.level}] — ${e.message}`).join(NL)
    return finalize(0, output, all)
  }

  if (cmd === 'inspect') {
    const file = args[1]
    if (!file) {
      return finalize(1, 'Usage: node tools/aap-validate/index.js inspect <descriptor.json> [--json] [-o|--output <file>]', {
        error: 'missing_file',
      })
    }
    const descriptor = JSON.parse(readFileSync(file, 'utf8'))
    const info = inspectDescriptor(descriptor)
    return finalize(info.valid ? 0 : 1, JSON.stringify(info, null, 2), info)
  }

  const file = cmd === 'validate' ? args[1] : cmd
  if (!file) {
    return finalize(
      1,
      'Usage: node tools/aap-validate/index.js <descriptor.json|doctor|inspect|errors> [--json] [-o|--output <file>]',
      { error: 'missing_command' },
    )
  }
  let descriptor
  try {
    descriptor = JSON.parse(readFileSync(file, 'utf8'))
  } catch (e) {
    const payload = { valid: false, file, error: e.message }
    return finalize(1, `Failed to parse ${file}: ${e.message}`, payload)
  }
  const result = validate(descriptor, specVersion ? { version: specVersion } : {})
  if (result.valid) {
    const payload = { valid: true, file }
    return finalize(0, jsonFlag ? JSON.stringify(payload, null, 2) : '✓ Valid AAP action descriptor', payload)
  }
  const payload = { valid: false, errors: result.errors }
  return finalize(
    1,
    jsonFlag ? JSON.stringify(payload, null, 2) : `✗ Invalid: ${result.errors.join(', ')}`,
    payload,
  )
}

export { canonicalJson, sha256Hex, AAP_ERROR_CATALOG, lookupAapError }

// CLI
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'))) {
  const { exitCode, output } = runAapCli(process.argv.slice(2))
  if (exitCode === 0) console.log(output)
  else console.error(output)
  process.exit(exitCode)
}
