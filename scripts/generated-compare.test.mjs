import assert from 'node:assert/strict'
import test from 'node:test'

import { artifactsMatch } from './generated-compare.mjs'

const document = '{\n  "openapi": "3.1.0"\n}\n'

test('an LF generator output matches a CRLF checkout', () => {
  assert.equal(artifactsMatch(document.replace(/\n/g, '\r\n'), document), true)
})

test('a substantive body change is detected', () => {
  assert.equal(artifactsMatch(document, document.replace('3.1.0', '3.1.1')), false)
})

test('a missing trailing newline is detected', () => {
  assert.equal(artifactsMatch(document, document.slice(0, -1)), false)
})

test('reordered content is detected even with the same bytes', () => {
  const reordered = '{\n  "openapi": "3.1.0",\n  "info": {}\n}\n'
  const original = '{\n  "info": {},\n  "openapi": "3.1.0"\n}\n'
  assert.equal(artifactsMatch(original, reordered), false)
})

test('trailing whitespace changes are detected', () => {
  assert.equal(artifactsMatch(document, document.replace('\n', ' \n')), false)
})
