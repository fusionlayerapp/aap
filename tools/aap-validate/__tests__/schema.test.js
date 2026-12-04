import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join, resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import Ajv from 'ajv'
import addFormats from 'ajv-formats'
import { validate, canonicalJson, sha256Hex } from '../index.js'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const SCHEMA = JSON.parse(readFileSync(join(ROOT, 'schema/action-descriptor.schema.json'), 'utf8'))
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

test('schema compiles', () => {
  const ajv = new Ajv({ allErrors: true, strict: false })
  addFormats(ajv)
  const check = ajv.compile(SCHEMA)
  assert.equal(typeof check, 'function')
})

test('every valid example validates', () => {
  const ajv = new Ajv({ allErrors: true, strict: false })
  addFormats(ajv)
  const check = ajv.compile(SCHEMA)
  const { valid } = exampleFiles(EXAMPLES_DIR)
  assert.ok(valid.length > 0)
  for (const file of valid) {
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(check(doc), true, `${file}: ${JSON.stringify(check.errors)}`)
    const res = validate(doc)
    assert.equal(res.valid, true, `${file}: ${res.errors.join(', ')}`)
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
  const check = ajv.compile(SCHEMA)
  const { invalid, valid } = exampleFiles(EXAMPLES_DIR)
  for (const file of invalid) {
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    assert.equal(check(doc) && validate(doc).valid, false, `Expected invalid: ${file}`)
  }
  const base = JSON.parse(readFileSync(valid[0], 'utf8'))
  const tampered = { ...base, description: 'tampered' }
  assert.equal(validate(tampered).valid, false)
  const missingReq = { ...base }
  delete missingReq.name
  assert.equal(check(missingReq), false)
})
