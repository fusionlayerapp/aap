import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join, resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'
import addFormats from 'ajv-formats'
import { validate, canonicalJson, sha256Hex } from '../index.js'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const SCHEMA_V01 = JSON.parse(readFileSync(join(ROOT, 'schema/action-descriptor.schema.json'), 'utf8'))
const SCHEMA_V02 = JSON.parse(readFileSync(join(ROOT, 'schema/v0.2/action-descriptor.schema.json'), 'utf8'))
const NEW_ID_BASE = 'https://github.com/fusionlayerapp/aap/spec/v0.2/'
const V02_SCHEMA_DIR = join(ROOT, 'schema/v0.2')
const EXAMPLES_DIR = join(ROOT, 'examples')

function exampleFiles(dir) {
  const valid = []
  const invalid = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      const sub = exampleFiles(full)
      if (/invalid/i.test(entry.name)) invalid.push(...sub.valid, ...sub.invalid)
      else { valid.push(...sub.valid); invalid.push(...sub.invalid) }
    } else if (entry.name.endsWith('.json')) {
      valid.push(full)
    }
  }
  return { valid, invalid }
}

function collectRefs(node, refs = []) {
  if (Array.isArray(node)) {
    for (const item of node) collectRefs(item, refs)
  } else if (node && typeof node === 'object') {
    if (typeof node.$ref === 'string') refs.push(node.$ref)
    for (const val of Object.values(node)) collectRefs(val, refs)
  }
  return refs
}

test('both v0.1 and v0.2 schemas compile', () => {
  const ajv = new Ajv({ allErrors: true, strict: false })
  addFormats(ajv)
  assert.equal(typeof ajv.compile(SCHEMA_V01), 'function')
  assert.equal(typeof ajv.compile(SCHEMA_V02), 'function')
})

test('every schema $id of the new version starts with the new base and omits hn2', () => {
  const files = readdirSync(V02_SCHEMA_DIR).filter((f) => f.endsWith('.json'))
  assert.ok(files.length > 0)
  for (const file of files) {
    const schema = JSON.parse(readFileSync(join(V02_SCHEMA_DIR, file), 'utf8'))
    assert.ok(typeof schema.$id === 'string', `${file} missing $id`)
    assert.ok(schema.$id.startsWith(NEW_ID_BASE), `${file} $id ${schema.$id} does not start with ${NEW_ID_BASE}`)
    assert.equal(schema.$id.includes('hn2'), false, `${file} $id must not contain hn2`)
    for (const ref of collectRefs(schema)) {
      if (ref.startsWith('http://') || ref.startsWith('https://')) {
        assert.ok(ref.startsWith(NEW_ID_BASE), `${file} $ref ${ref} does not start with ${NEW_ID_BASE}`)
        assert.equal(ref.includes('hn2'), false, `${file} $ref must not contain hn2`)
      }
    }
  }
  assert.equal(SCHEMA_V01.$id, 'https://github.com/hn2/aap/spec/v0.1/action-descriptor.schema.json')
})

test('every valid example validates against v0.2 and v0.1 descriptors validate against v0.1', () => {
  const ajv = new Ajv({ allErrors: true, strict: false })
  addFormats(ajv)
  const checkV02 = ajv.compile(SCHEMA_V02)
  const checkV01 = ajv.compile(SCHEMA_V01)
  const { valid } = exampleFiles(EXAMPLES_DIR)
  assert.ok(valid.length > 0)
  for (const file of valid) {
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(checkV02(doc), true, `${file} (v0.2): ${JSON.stringify(checkV02.errors)}`)
    const resV02 = validate(doc, { version: '0.2' })
    assert.equal(resV02.valid, true, `${file} (v0.2): ${resV02.errors.join(', ')}`)
    assert.equal(validate(doc).valid, true, `${file} (default): ${validate(doc).errors.join(', ')}`)

    const v01Doc = { ...doc, aap_version: '0.1' }
    delete v01Doc.descriptor_signature
    v01Doc.descriptor_signature = 'sha256:' + sha256Hex(canonicalJson(v01Doc))
    assert.equal(checkV01(v01Doc), true, `${file} (v0.1): ${JSON.stringify(checkV01.errors)}`)
    const resV01 = validate(v01Doc, { version: '0.1' })
    assert.equal(resV01.valid, true, `${file} (v0.1): ${resV01.errors.join(', ')}`)
    assert.equal(validate(v01Doc).valid, true, `${file} (v0.1 default): ${validate(v01Doc).errors.join(', ')}`)
  }
})

test('every example signature matches the section 7 rule', () => {
  const { valid } = exampleFiles(EXAMPLES_DIR)
  for (const file of valid) {
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    const copy = { ...doc }
    delete copy.descriptor_signature
    const expected = 'sha256:' + sha256Hex(canonicalJson(copy))
    assert.equal(doc.descriptor_signature, expected, `Signature mismatch in ${file}`)
  }
})

test('every invalid example is rejected', () => {
  const ajv = new Ajv({ allErrors: true, strict: false })
  addFormats(ajv)
  const checkV02 = ajv.compile(SCHEMA_V02)
  const checkV01 = ajv.compile(SCHEMA_V01)
  const { invalid, valid } = exampleFiles(EXAMPLES_DIR)
  for (const file of invalid) {
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(checkV02(doc) && validate(doc).valid, false, `Expected invalid: ${file}`)
  }
  const base = JSON.parse(readFileSync(valid[0], 'utf8'))
  const tampered = { ...base, description: 'tampered' }
  assert.equal(validate(tampered).valid, false)
  const missingReq = { ...base }
  delete missingReq.name
  assert.equal(checkV02(missingReq), false)
  assert.equal(checkV01({ ...missingReq, aap_version: '0.1' }), false)
})
